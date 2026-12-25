"""Check private paired trial sheets and print role-level aggregates only."""

import argparse
import csv
import json
import re
from collections import defaultdict
from pathlib import Path
from statistics import median

FACTS = ("edge", "application", "cloud", "link", "limits", "next")
ERRORS = ("unsupported_link", "unsupported_impact")
SOURCES = {"application", "gateway", "waf", "cloudtrail", "deployment", "inventory"}
SCHEDULE = (
    (("A", "timeline"), ("B", "assisted")),
    (("A", "assisted"), ("B", "timeline")),
    (("B", "timeline"), ("A", "assisted")),
    (("B", "assisted"), ("A", "timeline")),
)
SHEET = Path(__file__).resolve().parents[1] / "docs/evaluation/review-trials.csv"


def correct(row: dict) -> bool:
    return (
        row["status"] == "submitted"
        and all(row[k] == "1" for k in FACTS)
        and all(row[k] == "0" for k in ERRORS)
    )


def measure(rows: list[dict]) -> dict:
    times = [int(row["work_s"]) for row in rows if correct(row)]
    return {
        "trials": len(rows),
        "correct": len(times),
        "timeouts": sum(row["status"] == "timeout" for row in rows),
        "incomplete": sum(row["status"] == "incomplete" for row in rows),
        "median_correct_seconds": median(times) if times else None,
        "median_prep_seconds": median(int(row["prep_s"]) for row in rows) if rows else None,
        "missed": {k: sum(row[k] == "0" for row in rows) for k in FACTS},
        **{k: sum(row[k] == "1" for row in rows) for k in ERRORS},
    }


def summarize(rows: list[dict]) -> dict:
    pairs = defaultdict(dict)
    groups = defaultdict(list)
    for line, row in enumerate(rows, 2):
        try:
            person = row["reviewer"]
            role = row["role"]
            position = row["period"]
            if (
                None in row
                or None in row.values()
                or not re.fullmatch(r"R[0-9]{3}", person)
                or person == "R000"
                or role not in {"practitioner", "instructor", "student"}
                or row["consent"] != "yes"
                or position not in {"1", "2"}
                or row["status"] not in {"submitted", "incomplete", "timeout"}
                or not row["prep_s"].isdecimal()
                or not row["work_s"].isdecimal()
                or not 0 <= int(row["work_s"]) <= 480
                or (row["status"] == "timeout" and int(row["work_s"]) != 480)
                or not set(row["inspected"].split()) <= SOURCES
                or any(row[k] not in {"1", "0"} for k in FACTS + ERRORS)
            ):
                raise ValueError
            expected = SCHEDULE[(int(person[1:]) - 1) % 4][int(position) - 1]
            pair = pairs[person]
            if (
                (row["case"], row["mode"]) != expected
                or row["mode"] in pair
                or any(other["role"] != role for other in pair.values())
                or (correct(row) and not row["inspected"].strip())
            ):
                raise ValueError
            pair[row["mode"]] = row
            groups[role].append(row)
        except (KeyError, ValueError, TypeError):
            raise ValueError(f"Check consent, order, fields and scoring on row {line}") from None
    results = {}
    for role, trials in groups.items():
        people = {row["reviewer"] for row in trials}
        complete = [pairs[person] for person in people if len(pairs[person]) == 2]
        deltas = [
            int(pair["assisted"]["work_s"]) - int(pair["timeline"]["work_s"])
            for pair in complete
            if all(correct(row) for row in pair.values())
        ]
        results[role] = {
            "reviewers": len(people),
            "pairs": len(complete),
            "both_correct": len(deltas),
            "median_assisted_minus_timeline_seconds": median(deltas) if deltas else None,
            **{
                mode: measure([r for r in trials if r["mode"] == mode])
                for mode in ("timeline", "assisted")
            },
        }
    return {"reviewers": len(pairs), "trials": len(rows), "groups": results}


def read(path: Path) -> dict:
    with path.open(encoding="utf-8-sig", newline="") as stream:
        reader = csv.DictReader(stream)
        if reader.fieldnames != SHEET.read_text(encoding="utf-8").splitlines()[0].split(","):
            raise ValueError("Use the original trial sheet header")
        return summarize(list(reader))


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("sheet", type=Path)
    print(json.dumps(read(parser.parse_args().sheet), indent=2, sort_keys=True))
