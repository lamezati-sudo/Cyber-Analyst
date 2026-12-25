"""Inspect an already populated disposable CI project. Emit only aggregate evidence."""

import json
import os
import subprocess
from datetime import datetime, timedelta

from check_detections import sql
from check_stack import SESSION, Browser, require
from detection_lab import ROOT, publish
from setup_lab import NAMES

EXPECTED = {
    "conn": {"conn": 2},
    "dns": {"dns": 1},
    "dhcp": {"dhcp": 1},
    "inventory": {"inventory": 1},
    "sensor": {"sensor": 1},
    "sysmon": {"process": 2, "network": 1, "file": 1},
    "signins": {"signin": 2},
    "directory": {"directory": 1},
    "cloud": {"GetBucketLocation": 1, "AssumeRoleWithSAML": 1, "GetObject": 28},
    "bucket": {"bucket": 1},
    "trust": {"trust": 1},
    "mapping": {"mapping": 2},
    "resolution": {"resolution": 1},
}


def stored():
    # The scoped joins and null checks catch missing normalized rows as well as missing runs.
    rows = sql("""
    SELECT e.source,n.action,count(*),count(*) FILTER (WHERE
      n.normalization_version='1' AND n.parser_version=r.parser_version
      AND n.event_time<=n.available_at AND n.original_time::timestamptz=n.event_time
      AND n.original_availability::timestamptz=n.available_at
      AND n.source_fields<>'{}'::jsonb AND e.line>0 AND length(e.producer)>0
      AND length(e.source_event_id)>0 AND length(e.content)>0
      AND e.digest=encode(sha256(e.content),'hex')
      AND r.manifest_digest=encode(sha256(r.manifest),'hex'))
    FROM source_events e JOIN import_runs r ON (r.organization_id,r.dataset_id,r.id)=
      (e.organization_id,e.dataset_id,e.run_id)
    LEFT JOIN normalized_events n ON (n.organization_id,n.dataset_id,n.raw_id)=
      (e.organization_id,e.dataset_id,e.id)
    WHERE r.parser_version IN ('endpoint-1.0','saml-lab-1.0')
    GROUP BY e.source,n.action ORDER BY 1,2;
    """)
    actions = {}
    for line in rows.splitlines():
        source, action, count, verified = line.split("|")
        require(count == verified, "Missing or mismatched raw evidence, time or provenance")
        actions.setdefault(source, {})[action] = int(count)
    require(actions == EXPECTED, "Unexpected fixture actions")
    runs = {}
    for line in sql("""
       SELECT parser_version,count(*),sum(accepted),sum(duplicate),
         bool_and(finished_at IS NOT NULL AND checkpoint=total AND rejected=0 AND conflicting=0)
       FROM import_runs WHERE parser_version IN ('endpoint-1.0','saml-lab-1.0')
       GROUP BY parser_version;
    """).splitlines():
        version, batches, accepted, duplicates, complete = line.split("|")
        require(complete == "t" and int(duplicates) > 0, "Incomplete replay")
        runs[version] = dict(
            batches=int(batches), accepted=int(accepted), duplicates=int(duplicates)
        )
    require(
        {k: v["accepted"] for k, v in runs.items()} == {"endpoint-1.0": 10, "saml-lab-1.0": 38},
        "Incorrect replay totals",
    )
    return dict(
        actions=actions, verified_pairs=sum(sum(v.values()) for v in actions.values()), imports=runs
    )


def health(browser):
    rows = json.loads(browser.request("/api/v1/sources?limit=100", [200]))["items"]
    result = {}
    for version in ("endpoint-1.0", "saml-lab-1.0"):
        (delivery,) = [d for d in rows if d["parser_version"] == version]
        checkpoint = delivery["last_successful_checkpoint"]
        require(
            delivery["status"] == "complete"
            and 0 < checkpoint == delivery["checkpoint"]
            and delivery["rejected"] == delivery["conflicting"] == 0,
            "Invalid source status",
        )
        require(
            datetime.fromisoformat(delivery["last_success_at"]).utcoffset() == timedelta(),
            "Expected UTC last success",
        )
        counts = {}
        for s in delivery["sources"]:
            require(
                s["last_available_at"] and s["last_accepted_at"] and s["lag_seconds"] >= 0,
                "Missing source metrics",
            )
            counts[s["source"]] = s["accepted"]
        result[version] = dict(checkpoint=checkpoint, rejected=delivery["rejected"], counts=counts)
    require(
        {s: n for v in result.values() for s, n in v["counts"].items()}
        == {s: sum(values.values()) for s, values in EXPECTED.items()},
        "Health disagrees with source counts",
    )
    return result


def check():
    require(os.getenv("COMPOSE_PROJECT_NAME") == "cyber-analyst-ci", "Use the disposable CI stack")
    env = dict(s.split("=", 1) for s in (ROOT / ".env").read_text().splitlines() if "=" in s)
    tracked = subprocess.check_output(["git", "archive", "--format=tar", "HEAD"], cwd=ROOT)
    require(all(env[k].encode() not in tracked for k in NAMES), "Local secret in candidate")
    result = stored()
    for case in (4, 12):
        receipt = publish("north", env["NORTH_PASSWORD"], case)
        require(receipt.returncode == 0, "Cannot load negative control")
    origin = "http://127.0.0.1:" + os.getenv("LAB_PORT", env["LAB_PORT"])
    browser = Browser(origin)
    browser.login(dict(username="north", password=env["NORTH_PASSWORD"]))
    try:
        result["health"] = health(browser)
    finally:
        browser.request(SESSION, [204], method="DELETE")
    result["browser"] = json.loads(
        subprocess.check_output(["node", "frontend/acceptance-smoke.mjs"], cwd=ROOT)
    )
    expected = json.loads((ROOT / "docs/acceptance/lab-evidence.json").read_bytes())
    require(
        result == expected, "Acceptance evidence changed. Review the candidate before updating."
    )
    print(json.dumps(result, sort_keys=True, indent=2))
    return result


if __name__ == "__main__":
    check()
