"""Grade the ten synthetic investigations on the host, outside the engine."""

import argparse
import json
import subprocess
import sys
from datetime import datetime
from pathlib import Path
from uuid import uuid4

ROOT = Path(__file__).resolve().parents[1]
KEYS = ROOT / "benchmarks/web/expected"
REPORT = ROOT / "docs/evaluation/queue.txt"
EXTENDED = {
    5: "37dfc29a45d1e806",
    6: "b5e1304f0d93c671",
    7: "e8c4513e19be057f",
    8: "d9c317e0afab22c1",
    9: "003984e7c92ab281",
    10: "862911cb15bcbf20",
}


def task(number, key):
    extended = number in EXTENDED
    cutoffs = [p["as_of"] for p in key.get("checkpoints", [])]
    if extended:
        times = {
            5: ["10:04", "10:08"],
            6: ["10:08", "10:09"],
            7: ["10:04", "10:08"],
            8: ["10:08", "10:12"],
        }.get(number, ["10:08"])
        cutoffs = ["2027-01-04T" + t + ":00Z" for t in times]
    return dict(
        bundle=EXTENDED.get(number, key.get("dataset_id")),
        extended=extended,
        cutoffs=cutoffs,
        overlap=number == 8,
    )


def run(tasks):
    # A unique project isolates these synthetic workspaces from the running demo.
    compose = [
        "docker",
        "compose",
        "-p",
        "cyber-score-" + uuid4().hex,
        "--profile",
        "test",
        "--progress",
        "quiet",
    ]
    try:
        result = subprocess.run(
            [*compose, "run", "--rm", "--build", "-T", "test", "python", "-m", "tests.replay_lab"],
            input=json.dumps(tasks),
            text=True,
            stdout=subprocess.PIPE,
            cwd=ROOT,
            check=True,
        )
        return json.loads(result.stdout)
    finally:
        subprocess.run([*compose, "down", "--rmi", "local"], cwd=ROOT, check=True)


def compare(point, report, facts):
    problems = []
    for field in ("reason", "next_record"):
        if point[field] != report[field]:
            problems.append(f"{field} expected {point[field]!r}, got {report[field]!r}")
    if "as_of" in point and datetime.fromisoformat(point["as_of"]) != datetime.fromisoformat(
        report["as_of"]
    ):
        problems.append("wrong cutoff")
    if "evidence" in point and sorted(point["evidence"]) != sorted(
        e["source_id"] for e in report["evidence"]
    ):
        problems.append("visible evidence differs")
    for name in sorted(set(point["required"]) - facts):
        problems.append("missing " + name)
    for name in sorted(set(point["forbidden"]) & facts):
        problems.append("forbidden " + name)
    return problems


def grade(n, key, actual):
    if "error" in actual:
        return ["replay failed " + actual["error"]]
    reports = actual["reports"]
    final = reports[-1]
    queue = actual["after"]
    failures = []
    if actual["issues"] or actual["duplicate"] != actual["count"]:
        failures.append("delivery mismatch")
    if not actual["same"] or actual["before"] != queue:
        failures.append("exact replay changed decisions or queue")
    if not queue["cases"]:
        failures.append("no review persisted")
    if len(reports) != len(task(n, key)["cutoffs"]):
        failures.append("checkpoint count mismatch")
    facts = set(final["claims"])
    if n in (5, 7):
        if (
            not reports[0]["source_alerts"]
            or len(reports[0]["evidence"]) != 1
            or "case_opened" not in reports[0]["claims"]
        ):
            failures.append("independent alert did not open at first arrival")
        if not any(
            r["rule"] == "source_alert"
            and r["priority"] == reports[0]["source_alerts"][0]["severity"]
            for r in queue["cases"]
        ):
            failures.append("source priority lost")
    if n == 6:
        if (
            reports[0]["counts"]["linked_reads"] != 1
            or final["counts"]["linked_reads"]
            or final["counts"]["successful_reads"] != 1
        ):
            failures.append("incorrect withdrawal")
    if n == 8:
        # These are observations made by the grader, never self-certifications.
        facts.difference_update({"tenant_scoped", "one_logical_update"})
        other = actual["other"]
        peer = actual["other_queue"]
        if (
            actual["denied"]
            and other["dataset_id"] == final["dataset_id"]
            and other["source_alerts"] == final["source_alerts"]
            and other["analysis_id"] != final["analysis_id"]
            and "approval_context_retained" not in other["claims"]
            and peer["updates"] == 1
            and not peer["cases"][0]["approvals"]
            and {r["case_id"] for r in peer["cases"]}.isdisjoint(
                r["case_id"] for r in queue["cases"]
            )
        ):
            facts.add("tenant_scoped")
        if queue["updates"] == 1 and len(queue["cases"]) == 1 and len(final["source_alerts"]) == 1:
            facts.add("one_logical_update")
        if not any(
            r["disposition"] == "review_approval" and r["approvals"] for r in queue["cases"]
        ):
            failures.append("approval lost or review closed")
    if n == 9 and any(w["disposition"] == "escalate" for w in queue["cases"]):
        failures.append("package triggered escalation")
    if n == 10 and not any(
        c["status"] == "unknown" and c["resource"] == "statements" and c["action"] == "GetObject"
        for c in final["coverage"]
    ):
        failures.append("missing unknown object scope")
    if "checkpoints" in key:
        for point, report in zip(key["checkpoints"], reports, strict=False):
            failures.extend(
                point["as_of"] + " " + msg for msg in compare(point, report, set(report["claims"]))
            )
    else:
        failures.extend(compare(key, final, facts))
    return failures


def summarize(keys, results):
    lines = [
        "Cyber-Analyst  /  Synthetic queue evaluation",
        "Run python scripts/score.py from the repository root.",
        "Updates include material transitions during the first investigation.",
        "",
        "Case  Result  Final reason           Updates  Replay additions",
    ]
    failed = 0
    for n, key in enumerate(keys, 1):
        actual = results[n - 1] if len(results) >= n else {"error": "missing output"}
        try:
            issues = grade(n, key, actual)
            reason = actual["reports"][-1]["reason"]
            initial = actual["before"]["updates"]
            added = actual["after"]["updates"] - initial
        except (IndexError, KeyError, TypeError, ValueError) as exc:
            issues = [actual.get("error", "incomplete report " + type(exc).__name__)]
            reason, initial, added = "unavailable", "-", "-"
        failed += int(bool(issues))
        status = "FAIL" if issues else "PASS"
        lines.append(f"W{n:<4} {status}    {reason:<22} {initial:>7}  {added:>16}")
        lines.extend("      " + msg for msg in issues)
    lines.append(f"\n{len(keys) - failed} passed, {failed} failed.")
    return "\n".join(lines) + "\n", int(bool(failed) or len(results) != len(keys))


def main():
    parser = argparse.ArgumentParser()
    mode = parser.add_mutually_exclusive_group()
    mode.add_argument("--record", action="store_true", help="Save the successful synthetic report")
    mode.add_argument(
        "--check", action="store_true", help="Also compare with the committed transcript"
    )
    args = parser.parse_args()
    keys = [json.loads((KEYS / f"W{i:02}.json").read_bytes()) for i in range(1, 11)]
    tasks = [task(i, key) for i, key in enumerate(keys, 1)]
    output, status = summarize(keys, run(tasks))
    print(output, end="")
    if not status and args.record:
        REPORT.write_text(output, encoding="utf-8", newline="\n")
    if args.check and REPORT.read_text(encoding="utf-8") != output:
        print("The recorded transcript differs.", file=sys.stderr)
        return 1
    return status


if __name__ == "__main__":
    sys.exit(main())
