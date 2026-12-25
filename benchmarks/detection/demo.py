"""Show one synthetic investigation without reading the answer key or starting Docker."""

import argparse
import json

from backend.detection.engine import evaluate, policy

from .generate import cases


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--case", type=int, choices=range(1, 19), default=13)
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    bundle = list(cases())[args.case - 1]
    result = evaluate(bundle, policy())
    if args.json:
        print(json.dumps(result, indent=2, sort_keys=True))
        return
    print(result["version"], result["cutoff"])
    account = result["account"]
    print("Account at issuance", account["account"] or account["status"])
    print(account["next_check"])
    impact = result["impact"]
    print("Object coverage", impact["coverage"])
    for key in ("requests", "successes", "distinct_keys", "denied", "unknown"):
        print(key, impact[key] if impact[key] is not None else "unobserved")
    for row in impact["partial"]:
        print(
            row["event"],
            row["receipt"],
            "Partial response",
            row["bytes"],
            "of",
            row["total"],
            "bytes",
        )
    for item in result["findings"]:
        print(item["rule"], item["severity"], item["reason"])
        details = item["details"]
        if item["rule"] == "R2":
            print(
                details["distinct_keys"],
                "distinct keys from",
                details["start"],
                "through",
                details["end"],
            )
            print(*details["tickets"], details["review"])
        print("Supporting records", *item["refs"])
    for gap in sorted({message for group in result["gaps"].values() for message in group}):
        print(gap)
    print(result["assessment"])


if __name__ == "__main__":
    main()
