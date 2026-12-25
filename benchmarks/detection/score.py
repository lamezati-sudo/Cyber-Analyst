"""Independent answer key. P15 also requires the live isolated-stack check."""

import argparse
import json
from dataclasses import replace
from pathlib import Path

from backend.detection.engine import evaluate, policy
from backend.identity.sources import canonical, digest, instant
from benchmarks.identity.generate import time

from .generate import cases, permute, rename

ROOT = Path(__file__).resolve().parents[2]
SEEDS = tuple(range(10))
EXPECTED = (
    ("unresolved", ""),
    ("unresolved", ""),
    ("Ben", "12"),
    ("conflicted", "12"),
    ("Ben", "12"),
    ("Asha", "12"),
    ("unresolved", "12"),
    ("unresolved", "12"),
    ("unresolved", ""),
    ("Ben", "12"),
    ("Ben", "1"),
    ("Ben", ""),
    ("Ben", "12"),
    ("Ben", "12345"),
    ("unresolved", ""),
    ("conflicted", "12"),
    ("Ben", "12"),
    ("Ben", "1"),
)
COUNTS = {10: (30, 26, 24, 4, 0), 11: (28, 0, 0, 28, 0), 12: (None,) * 5, 18: (28, 19, 19, 4, 5)}


def check(ok, reason):
    if not ok:
        raise ValueError(reason)


def grade(number, report):
    account, rules = EXPECTED[number - 1]
    claim = report["account"]
    impact = report["impact"]
    check((claim["account"] or claim["status"]) == account, "Unexpected account")
    reasons = {
        1: "missing_issuance",
        2: "missing_issuance",
        4: "conflicting_history",
        5: "issuer_resolution",
        7: "unverified_subject",
        8: "missing_history",
        9: "missing_or_invalid_key",
        15: "missing_issuance",
        16: "conflicting_history",
    }
    check(claim["reason"] == reasons.get(number, "historical_binding"), "Wrong basis for account")
    counts = tuple(
        impact[key] for key in ("requests", "successes", "distinct_keys", "denied", "unknown")
    )
    check(counts == COUNTS.get(number, (28, 24, 24, 4, 0)), "Impact differs")
    findings = report["findings"]
    check([r["rule"] for r in findings] == ["R" + r for r in rules], "Rule set differs")
    refs = {e["ref"] for e in report["evidence"]}
    check(
        all(
            f["refs"] and set(f["refs"]) <= refs and f["version"] == report["version"]
            for f in findings
        ),
        "Unsupported finding",
    )
    check(
        all(report[k] == "unknown" for k in ("operator", "delivery", "cloud_endpoint")),
        "Unsupported attribution",
    )
    check(
        set(claim.get("mappings", []) + claim.get("audits", [])) <= refs, "Unknown account evidence"
    )
    if number == 5:
        check(
            len(claim["confirmed"]) == len(claim["superseded"]) == len(claim["audits"]) == 1,
            "Missing historical adjudication",
        )
    if rules:
        check(len(report["sessions"]) == 1, "Missing unique issuance")
        session = report["sessions"][0]
        attempts = {e["ref"] for e in report["evidence"] if e["kind"] == "object"}
        successes = {e["ref"] for e in report["evidence"] if e.get("outcome") == "success"}
        check(
            set(session["objects"]) == attempts
            and set(findings[0]["refs"]) == attempts | {session["issuance"]},
            "Unexplained request association",
        )
        if "2" in rules:
            burst = findings[1]
            check(
                set(burst["refs"])
                == successes | {session["issuance"], *burst["details"]["tickets"]}
                and burst["details"]["distinct_keys"] == impact["distinct_keys"],
                "Wrong burst evidence",
            )
    if number == 12:
        check(
            not report["sessions"]
            and claim.get("issuance") in refs
            and impact["coverage"] == "excluded",
            "Missing selector distinction",
        )
    tickets = [ticket for f in findings for ticket in f["details"].get("tickets", [])]
    check(len(tickets) == int(number == 13), "Approved context missing or over-applied")
    check(len(impact["partial"]) == int(number == 17), "Partial disclosure differs")
    return dict(
        case=f"P{number:02d}",
        account=account,
        counts=list(counts),
        rules=[f["rule"] for f in findings],
        findings=[f["id"] for f in findings],
        digest=digest(canonical(report)),
    )


def verify():
    cfg = policy()
    cases_list = list(cases())
    check(len(cases_list) == len(EXPECTED), "Unexpected benchmark size")
    results = []
    for seed in (None, 19, 47):
        suite = [rename(b, seed) if seed is not None else b for b in cases_list]
        check(suite[0] == suite[1], "Visible pair differs")
        reports = []
        for i, b in enumerate(suite, 1):
            result = evaluate(b, cfg)
            summary = grade(i, result)
            repeat = evaluate(replace(b, cloud=b.cloud * 2, hosts=b.hosts * 2), cfg)
            check(repeat == result, "Duplicate delivery changed report")
            if seed is None:
                results.append(summary)
            else:
                check(
                    set(e.ref for e in b.cloud).isdisjoint(e.ref for e in cases_list[i - 1].cloud),
                    "Ground identifiers reused",
                )
            reports.append(result)
        check(reports[0] == reports[1] == reports[14], "Shared visible input has divergent results")
        for order in SEEDS:
            shuffled = permute(suite[15], order)
            for minute, reference in ((18, 1), (23, 2), (31, 3)):
                snapshot = evaluate(replace(shuffled, cutoff=instant(time(minute))), cfg)
                check(snapshot == reports[reference], "Arrival history changed")
    return dict(
        configuration=cfg,
        base_cases=results,
        renamed_seeds=[19, 47],
        order_seeds=list(SEEDS),
        replay_comparisons=54,
        order_cutoff_comparisons=90,
        isolation="Offline comparison only. Run scripts/check_detections.py and the browser test for P15.",
    )


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--record", action="store_true")
    args = parser.parse_args()
    result = verify()
    output = ROOT / "docs/evaluation/detection-results.json"
    payload = (json.dumps(result, indent=2, sort_keys=True) + "\n").encode()
    if args.record:
        output.write_bytes(payload)
    check(output.read_bytes() == payload, "Saved detection benchmark differs")
    for item in result["base_cases"]:
        print(item["case"], item["account"], item["counts"], item["rules"])
    print(
        "18 offline cases, 36 renamed repeats, 54 replays, 90 order/cutoff checks passed. P15 isolation requires stack CI."
    )


if __name__ == "__main__":
    main()
