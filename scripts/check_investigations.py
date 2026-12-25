"""Exercise all indexed pivots, case history and handoff as distinct lab principals."""

import json
import os
import secrets
import subprocess
from urllib.parse import urlencode
from uuid import uuid4

from check_detections import sql
from check_stack import SESSION, Browser
from detection_lab import ROOT, publish
from enroll_partner import enroll


def check():
    if os.getenv("COMPOSE_PROJECT_NAME") != "cyber-analyst-ci":
        raise RuntimeError("Disposable CI project required")
    env = dict(
        line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line
    )
    origin = "http://127.0.0.1:" + os.getenv("LAB_PORT", env["LAB_PORT"])
    pwd = env["NORTH_PASSWORD"]
    path = "/api/v1/investigations"
    query = dict(
        start="2027-01-04T01:00:00Z", end="2027-01-04T03:00:00Z", kind="account", term="Asha"
    )
    login = Browser(origin)
    res = publish("north", pwd, 13, demo=True)
    assert res.returncode == 0, "Synthetic demonstration unavailable"
    demo = json.loads(res.stdout)
    repeated = publish("north", pwd, 13, demo=True)
    assert json.loads(repeated.stdout) == dict(demo, replay=True)
    dataset = demo["dataset"]
    detail = path + "/" + dataset
    endpoint = detail + "/revisions"
    login.request(detail, [401])
    login.login(dict(username="south", password=env["SOUTH_PASSWORD"]))
    login.request(detail, [403])
    login.request(SESSION, [204], method="DELETE")
    login.login(dict(username="north", password=pwd))

    def search(code=200, **overrides):
        return json.loads(login.request(path + "?" + urlencode(dict(query, **overrides)), [code]))

    assert not search(start="2027-01-04T02:18:00Z")["runs"]
    search(422, kind="ip", term="invalid")
    search(422, kind="anything")
    search(422, start="2027-01-04T02:00:00")
    search(422, end=query["start"])
    for kind, term, ref in (
        ("ip", "10.22.0.15", None),
        ("device", "laptop-15", "I1"),
        ("account", "aSHa", "E1"),
        ("event", "811", None),
        ("alert", "R5", None),
        ("resource", "reports/01.csv", "C1"),
    ):
        run = next(r for r in search(kind=kind, term=term)["runs"] if r["dataset"] == dataset)
        assert run["hits"] and (not ref or ref in run["hits"])
    assert dataset not in [
        r["dataset"] for r in search(kind="event", term="C1", end="2027-01-04T02:13:00Z")["runs"]
    ]
    assert dataset in [
        r["dataset"] for r in search(kind="event", term="C1", start="2027-01-04T02:13:00Z")["runs"]
    ]
    saved = json.loads(login.request(detail, [200]))
    assert (
        len(saved["findings"]) == 5
        and saved["account"] == "Asha"
        and saved["impact"]["coverage"] == "covered"
    )
    assert all(set(edge["refs"]) <= saved["records"].keys() for edge in saved["edges"])
    for k in ("ASIA", "CommandLine", "accessKeyId", "sessionToken"):
        assert k not in json.dumps(saved)
    assert sql("""SELECT count(*) FROM pg_indexes WHERE indexname IN ('ix_investigation_lookup','ix_investigation_window');
        SELECT has_table_privilege('lab_api','case_journal','UPDATE') OR has_table_privilege('lab_api','case_journal','DELETE')
        OR has_table_privilege('lab_import','case_journal','INSERT');""").splitlines() == ["2", "f"]
    print("Six pivots, interval boundaries, evidence, replay and grants passed.", flush=True)
    partner = secrets.token_urlsafe(32)
    enroll(partner)
    catalog = search()
    owner = next(uid for uid, name in catalog["owners"].items() if name == "Sam Rivera")
    body = dict(
        case_id=str(uuid4()),
        analysis=demo["analysis"],
        previous=0,
        search=query,
        title="Cloud review",
        team="Identity",
        severity="high",
        owner=owner,
        status="Open",
        description="After-hours reads",
        conclusion="Account at issuance supported",
        next_steps="Verify delivery",
        note="Check device separately",
        citations=["C1", "M3"],
    )

    def save(expected, **changes):
        login.request(endpoint, [expected], method="POST", body=dict(body, **changes))

    save(422, owner=str(uuid4()))
    save(422, citations=["missing"])
    save(404, analysis=str(uuid4()))
    save(422, search=dict(query, term="unavailable"))
    save(201)
    save(409)
    save(422, previous=1, status="Closed", conclusion="")
    login.request(SESSION, [204], method="DELETE")
    login.login(dict(username="relief", password=partner))
    assert json.loads(login.request(detail, [200]))["history"][-1]["owner"] == owner
    save(201, previous=1, status="Waiting", note="Requested job output")
    trail = json.loads(login.request(detail, [200]))["history"][-2:]
    assert [v["revision"] for v in trail] == [1, 2] and trail[0]["actor"] != trail[1]["actor"]
    assert trail[0]["note"] == body["note"] and trail[1]["citations"] == body["citations"]
    login.request(SESSION, [204], method="DELETE")
    print(
        "Two analysts, immutable revisions, invalid citations, stale edits and ownership passed.",
        flush=True,
    )
    subprocess.run(
        ["node", "frontend/investigations-smoke.mjs"], cwd=ROOT, input=partner.encode(), check=True
    )


if __name__ == "__main__":
    check()
