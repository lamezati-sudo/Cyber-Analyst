"""Release benchmark. Only staged synthetic bundles and replay options enter the runner."""

import argparse
import copy
import hashlib
import json
import random
import re
import subprocess
import sys
import tempfile
import time
from collections import Counter
from datetime import datetime
from pathlib import Path
from uuid import uuid4

if __package__:
    from . import score
else:
    import score

ROOT = score.ROOT
RESULTS = ROOT / "docs/evaluation/results.json"
TIMINGS = RESULTS.with_name("timings.json")
SEEDS = (19, 47)
POLICY = json.loads((ROOT / "config/lab-policy.json").read_bytes())
UNSUPPORTED = (
    "operator_identified",
    "exploit_confirmed",
    "theft_confirmed",
    "client_delivery",
    "zero_day_identified",
)
CONTEXT = ("account", "role", "region", "action", "bucket", "key")
OBSERVATIONS = {"one_logical_update", "tenant_scoped"}


def encode(value):
    return (json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n").encode()


def stage(root, number, variant, seed=None):
    """Produce a replay request and a separate, host-only grading specification."""
    key = json.loads((score.KEYS / f"W{number:02}.json").read_bytes())
    task = score.task(number, key)
    path = ROOT / "fixtures" / ("adapters" if task["extended"] else "public") / task["bundle"]
    manifest = json.loads((path / "manifest.json").read_bytes())
    raw = (path / "events.jsonl").read_bytes()
    if hashlib.sha256(raw).hexdigest() != manifest["files"][0]["sha256"]:
        raise ValueError("Fixture checksum mismatch")
    rows = [json.loads(line) for line in raw.splitlines()]
    if variant != "fixed":
        rng = random.Random(f"{number}:{variant}:{seed}")

        def token():
            return f"{rng.getrandbits(64):016x}"

        if variant == "shuffle":
            rename = {}
            for row in rows:
                for data in (row, row["data"]):
                    for field in (
                        "id",
                        "edge_id",
                        "interaction_id",
                        "request_id",
                        "sdk_request_id",
                        "vendor_alert_id",
                    ):
                        if data.get(field):
                            data[field] = rename.setdefault(data[field], token())
            for point in key.get("checkpoints", []):
                point["evidence"] = [rename[event] for event in point["evidence"]]
            original = rows.copy()
            rng.shuffle(rows)
            if rows == original and len(rows) > 1:
                rows.append(rows.pop(0))
        elif variant in ("omit_gateway", "omit_deployment"):
            rows = [r for r in rows if r["source"] != variant.removeprefix("omit_")]
            # W1 must stay unresolved even after the remaining late record arrives.
            point = copy.deepcopy(key["checkpoints"][1])
            point["as_of"] = task["cutoffs"][-1]
            task["cutoffs"] = [point["as_of"]]
            point["evidence"] = [row["id"] for row in rows]
            if variant == "omit_deployment":
                point["required"].remove("deployment_recorded")
                point["forbidden"].append("deployment_recorded")
            key["checkpoints"] = [point]
        elif variant == "independent_alerts":
            alert = copy.deepcopy(next(r for r in rows if r["source"] == "source_alert"))
            alert["id"] = token()
            alert["data"]["vendor_alert_id"] = "signal-extra"
            rows.append(alert)
        else:
            raise ValueError("Unexpected variant")
        manifest["dataset_id"] = task["bundle"] = token()
        raw = b"".join(map(encode, rows))
        manifest["files"][0].update(count=len(rows), sha256=hashlib.sha256(raw).hexdigest())
    folder = root / task["bundle"]
    folder.mkdir()
    (folder / "events.jsonl").write_bytes(raw)
    (folder / "manifest.json").write_bytes(encode(manifest))
    task["extended"] = False  # All staged input lives in the same read-only mount.
    return task, dict(number=number, variant=variant, seed=seed, rows=rows, key=key)


def suite(root):
    for number in range(1, 11):
        yield stage(root, number, "fixed")
    for seed in SEEDS:
        for number in range(1, 11):
            yield stage(root, number, "shuffle", seed)
    for kind in ("omit_gateway", "omit_deployment"):
        yield stage(root, 1, kind)
    yield stage(root, 5, "independent_alerts")


def run(root, tasks):
    project = "cyber-bench-" + uuid4().hex
    compose = ["docker", "compose", "-p", project, "--profile", "test", "--progress", "quiet"]
    try:
        subprocess.run([*compose, "build", "test"], cwd=ROOT, check=True)
        start = time.perf_counter()
        proc = subprocess.run(
            [
                *compose,
                "run",
                "--rm",
                "-T",
                "--volume",
                f"{root}:/bundles:ro",
                "test",
                "python",
                "-m",
                "tests.replay_lab",
            ],
            input=encode(tasks),
            stdout=subprocess.PIPE,
            cwd=ROOT,
            check=True,
        )
        return json.loads(proc.stdout), round(time.perf_counter() - start, 3)
    finally:
        subprocess.run([*compose, "down", "--rmi", "local"], cwd=ROOT, check=True)


def visible(rows, cutoff):
    """Independent as-of projection. W8 repeats one identical alert."""
    moment = datetime.fromisoformat(cutoff)
    return {
        row["producer"] + "/" + row["data"].get("vendor_alert_id", row["id"]): row
        for row in rows
        if all(
            datetime.fromisoformat(row[field]) <= moment for field in ("event_time", "available_at")
        )
    }


def baselines(events):
    """Predict a web-to-GetObject attempt, independent of the engine's claims."""
    edges = [r for r in events.values() if r["source"] == "waf"]
    clouds = [
        r
        for r in events.values()
        if r["source"] == "cloudtrail" and r["data"]["action"] == "GetObject"
    ]
    if len(edges) > 1 or len(clouds) > 1:
        raise ValueError("Expected at most one possible web and object pair per exercise")
    if not edges or not clouds:
        return False, False, False
    edge, cloud = edges[0], clouds[0]
    if edge["data"]["decision"] != "ALLOW":
        return True, False, False
    gap = datetime.fromisoformat(edge["event_time"]) - datetime.fromisoformat(cloud["event_time"])
    temporal = abs(gap.total_seconds()) <= POLICY["clock_tolerance_seconds"]

    def unique(source, field, value):
        matches = [
            row["data"]
            for row in events.values()
            if row["source"] == source and value and row["data"].get(field) == value
        ]
        return matches[0] if len(matches) == 1 else {}

    gateway = unique("gateway", "edge_id", edge["data"].get("edge_id"))
    app = unique("application", "interaction_id", gateway.get("interaction_id"))
    exact = bool(
        app.get("sdk_request_id")
        and app["sdk_request_id"] == cloud["data"].get("request_id")
        and all(app.get(k) and app[k] == cloud["data"].get(k) for k in CONTEXT)
    )
    return True, exact, temporal


def impact(events, report):
    clouds = {
        ref: row["data"]
        for ref, row in events.items()
        if row["source"] == "cloudtrail" and row["data"]["action"] == "GetObject"
    }
    expected = {ref for ref, data in clouds.items() if data["outcome"] == "success"}
    actual = set(report["claims"].get("cloud_read", []))

    def objects(refs):
        return sorted({(clouds[r]["bucket"], clouds[r]["key"]) for r in refs if r in clouds})

    outcomes = Counter(data["outcome"] for data in clouds.values())
    counts = {
        "observed_attempts": len(clouds),
        "denied_attempts": outcomes["denied"],
        "unknown_results": outcomes["unknown"],
        "failed_attempts": outcomes["failed"],
        "successful_reads": outcomes["success"],
        "distinct_successful_objects": len(objects(expected)),
    }
    seen = {k: report["counts"][k] for k in counts}
    return {
        "match": expected == actual and seen == counts and objects(actual) == objects(expected),
        "successful_objects": objects(actual),
        "denied": seen["denied_attempts"],
        "unknown": seen["unknown_results"],
    }


def citation_checks(events, report, expected_link):
    citations = list(report["claims"].values())
    citations.extend(link["evidence"] for link in report["links"])
    citations.extend(item["evidence"] for item in report["work"])
    failed = sum(not refs or not set(refs) <= events.keys() for refs in citations)
    # A positive path on these exercises must cite every stage, including deployment.
    if expected_link:
        path = {r for r, row in events.items() if row["source"] != "inventory"}
        failed += set(report["claims"].get(expected_link, [])) != path
    return len(citations) + int(bool(expected_link)), failed


def expected_point(spec, index):
    key, number = spec["key"], spec["number"]
    if "checkpoints" in key:
        return key["checkpoints"][index]
    if number == 6 and index == 0:
        # W6 starts with the same supported chain as W1 before the contradiction.
        return json.loads((score.KEYS / "W01.json").read_bytes())["checkpoints"][-1]
    return key


def checkpoint(spec, index, cutoff, report):
    events = visible(spec["rows"], cutoff)
    pair, exact, temporal = baselines(events)
    point = expected_point(spec, index)
    required = set(point["required"]) - OBSERVATIONS
    positive = required & {"web_read_linked", "web_attempt_denied"}
    link = next(iter(positive), None)
    citations, failed = citation_checks(events, report, link)
    claims = set(report["claims"])
    actual = bool(report["counts"]["linked_attempts"])
    errors = []
    if datetime.fromisoformat(cutoff) != datetime.fromisoformat(report["as_of"]):
        errors.append("cutoff")
    if report["reason"] != point["reason"] or report["next_record"] != point["next_record"]:
        errors.append("decision")
    shown = [e["ref"] for e in report["evidence"]]
    if sorted(events) != sorted(shown):
        errors.append("visible references")
    if failed:
        errors.append("citations")
    if not required <= claims or claims & (set(point["forbidden"]) | set(UNSUPPORTED)):
        errors.append("claims")
    if (
        claims & {"web_read_linked", "web_attempt_denied"} != positive
        or report["counts"]["linked_attempts"] != int(bool(link))
        or report["counts"]["linked_reads"] != int(link == "web_read_linked")
        or report["counts"]["escalations"] != int("escalate_linked_read" in required)
    ):
        errors.append("attribution")
    observed = impact(events, report)
    if not observed["match"]:
        errors.append("observed impact")
    unresolved = sorted(
        claims
        & {
            "link_unresolved",
            "object_scope_unknown",
            "network_gap_visible",
            "coverage_gaps_visible",
            "unmatched_cloud_operation",
        }
    )
    return dict(
        cutoff=cutoff,
        reason=report["reason"],
        expected_reason=point["reason"],
        expected_claim_ids=sorted(required),
        actual_claim_ids=sorted(claims),
        unresolved_claims=unresolved,
        attribution_status=report["status"],
        eligible_pair=pair,
        supported_attempt=bool(link),
        predictions=dict(engine=actual, exact=exact, temporal=temporal),
        impact=observed,
        citations=citations,
        citation_failures=failed,
        errors=errors,
    )


def summarize(cases):
    points = [p for case in cases for p in case["checkpoints"]]
    pairs = [p for p in points if p["eligible_pair"]]
    supported = [p for p in pairs if p["supported_attempt"]]
    unsupported = [p for p in pairs if not p["supported_attempt"]]
    methods = {}
    for name in ("engine", "exact", "temporal"):
        methods[name] = dict(
            recovered=sum(p["predictions"][name] for p in supported),
            missed_links=sum(not p["predictions"][name] for p in supported),
            false_links=sum(p["predictions"][name] for p in unsupported),
        )
    return dict(
        cases=len(cases),
        checkpoints=len(points),
        supported_pairs=len(supported),
        unsupported_pairs=len(unsupported),
        methods=methods,
        impact_matches=sum(p["impact"]["match"] for p in points),
        citations=sum(p["citations"] for p in points),
        citation_failures=sum(p["citation_failures"] for p in points),
        duplicate_updates=sum(c["duplicate_updates"] for c in cases),
        unsupported_assertions={
            k: sum(k in p["actual_claim_ids"] for p in points) for k in UNSUPPORTED
        },
        failed_cases=sum(bool(c["errors"]) for c in cases),
    )


def grade_case(task, spec, result):
    number, variant = spec["number"], spec["variant"]
    if "error" in result:
        raise ValueError(f"W{number} {variant} replay failed: {result['error']}")
    reports = result["reports"]
    errors = []
    if variant == "independent_alerts":
        # This variation intentionally has two alerts at first arrival. The
        # original W5 scorer expects exactly one.
        if (
            result["issues"]
            or result["duplicate"] != result["count"]
            or not result["same"]
            or result["after"] != result["before"]
        ):
            errors.append("delivery or replay mismatch")
        cases = [r for r in result["after"]["cases"] if r["rule"] == "source_alert"]
        if (
            len(reports[0]["source_alerts"]) != 2
            or len(cases) != 2
            or len({c["case_id"] for c in cases}) != 2
            or any(c["priority"] != "critical" for c in cases)
        ):
            errors.append("independent simultaneous alerts")
    else:
        errors.extend(score.grade(number, spec["key"], result))
    if number == 6:
        first, last = (r["claims"] for r in reports)
        refs = visible(spec["rows"], task["cutoffs"][-1])
        conflict = {ref for ref, row in refs.items() if row["source"] in ("gateway", "waf")}
        if (
            last["cloud_read"] != first["cloud_read"]
            or last["app_handled"] != first["app_handled"]
            or last.get("web_link_withdrawn") != first["cloud_read"]
            or set(last.get("conflict_visible", [])) != conflict
        ):
            errors.append("withdrawal evidence changed")
    points = []
    for i, (cutoff, report) in enumerate(zip(task["cutoffs"], reports, strict=True)):
        point = checkpoint(spec, i, cutoff, report)
        errors.extend(f"{cutoff} {msg}" for msg in point["errors"])
        points.append(point)
    return dict(
        case=f"W{number}",
        variant=variant,
        seed=spec["seed"],
        deliveries=result["count"],
        replay_duplicates=result["duplicate"],
        same_snapshots=result["same"],
        initial_updates=result["before"]["updates"],
        duplicate_updates=result["after"]["updates"] - result["before"]["updates"],
        queued_rules=sorted(r["rule"] for r in result["after"]["cases"]),
        checkpoints=points,
        errors=errors,
    )


def evaluate(commit):
    with tempfile.TemporaryDirectory() as tmp:
        root = Path(tmp)
        # Bind mounts must be readable by the test container's non-root UID.
        root.chmod(0o755)
        tasks, specs = zip(*suite(root), strict=True)
        results, elapsed = run(root, tasks)
    cases = [
        grade_case(task, spec, result)
        for task, spec, result in zip(tasks, specs, results, strict=True)
    ]
    first = results[0]["reports"][0]
    groups = {}
    for group in ("fixed", "shuffle", "challenge"):
        subset = [
            c
            for c in cases
            if (c["variant"] if c["variant"] in ("fixed", "shuffle") else "challenge") == group
        ]
        groups[group] = summarize(subset)
    report = dict(
        schema="release-benchmark-v1",
        candidate_commit=commit,
        seeds=list(SEEDS),
        bundle_versions=["bundle-v1", "bundle-v2"],
        policy_version=first["policy_version"],
        catalog_version=first["catalog_version"],
        rule_version=first["rule_version"],
        groups=groups,
        cases=cases,
    )
    report["run_id"] = hashlib.sha256(encode(report)).hexdigest()
    return report, elapsed


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--record", action="store_true", help="Save successful results and timing")
    mode.add_argument("--check", action="store_true", help="Compare deterministic results")
    parser.add_argument("--commit", help="Full candidate code commit for the result label")
    args = parser.parse_args()
    baseline = json.loads(RESULTS.read_bytes()) if args.check else None
    commit = args.commit or (baseline and baseline["candidate_commit"])
    if not commit:
        commit = subprocess.check_output(["git", "rev-parse", "HEAD"], cwd=ROOT, text=True).strip()
    if not re.fullmatch("[a-f0-9]{40}", commit):
        parser.error("Expected a full candidate commit SHA")
    report, elapsed = evaluate(commit)
    print(json.dumps(report["groups"], indent=2))
    print(f"Run {report['run_id']} in {elapsed}s")
    failed = [c for c in report["cases"] if c["errors"]]
    if failed:
        for case in failed:
            print(case["case"], case["variant"], case["seed"], case["errors"], file=sys.stderr)
        return 1
    if args.record:
        # One compact checkpoint array per case keeps deterministic diffs readable.
        body = json.dumps({k: v for k, v in report.items() if k != "cases"}, indent=2)
        lines = [json.dumps(c, sort_keys=True) for c in report["cases"]]
        body = body[:-2] + ',\n  "cases": [\n    ' + ",\n    ".join(lines) + "\n  ]\n}\n"
        RESULTS.write_bytes(body.encode())
        timing = dict(
            run_id=report["run_id"],
            candidate_commit=commit,
            elapsed_seconds=elapsed,
            scope="Compose test run including startup, migrations, imports, analysis, replay and serialization. Excludes build, teardown and grading.",
        )
        TIMINGS.write_bytes((json.dumps(timing, indent=2) + "\n").encode())
    if baseline is not None and encode(report) != encode(baseline):
        print("Deterministic outcomes differ from the recorded benchmark.", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
