"""Grade actual CLI responses outside the runtime. Run only in the disposable project."""

import argparse
import json
import os
import subprocess
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REPORT = ROOT / "docs" / "evaluation" / "first-investigation.txt"


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--record",
        action="store_true",
        help="Replace the synthetic transcript after all checks pass",
    )
    args = parser.parse_args()
    if os.getenv("COMPOSE_PROJECT_NAME") != "cyber-analyst-ci":
        raise RuntimeError("Use a disposable cyber-analyst-ci project")
    env = dict(
        line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line
    )

    def invoke(*command: str, user: str = "north", denied: bool = False):
        result = subprocess.run(
            [
                "docker",
                "compose",
                "run",
                "--rm",
                "--no-deps",
                "-T",
                "importer",
                "--user",
                user,
                *command,
            ],
            cwd=ROOT,
            text=True,
            capture_output=True,
            input=env[user.upper() + "_PASSWORD"] + "\n",
        )
        if result.returncode != (2 if denied else 0):
            raise RuntimeError("Unexpected case CLI status")
        if denied:
            assert not result.stdout and '"error"' in result.stderr
            return None
        return json.loads(result.stdout)

    transcript = [
        "Cyber-Analyst  /  First investigation  /  Synthetic records",
        "Run python scripts/check_cases.py in the disposable Compose project.",
        "The host prints selected CLI fields. Only deterministic dataset and synthetic source IDs are shown.",
        "All times are UTC on 2027-01-04. The comparison uses source IDs for reproducibility.",
    ]
    decisions = []
    for i in range(1, 5):
        key = json.loads((ROOT / f"benchmarks/web/expected/W{i:02}.json").read_text())
        bundle = key["dataset_id"]
        receipt = invoke("import", bundle)
        assert receipt["rejected"] == receipt["conflicting"] == 0
        dataset = receipt["dataset_id"]
        snapshots = invoke("case", dataset, "--checkpoints", "--json")
        assert len(snapshots) == 3
        if i == 1:
            invoke("case", dataset, "--checkpoints", "--json", user="south", denied=True)
            assert invoke("case", dataset, "--as-of", key["checkpoints"][1]["as_of"], "--json") == [
                snapshots[1]
            ]
        decisions.append(snapshots)
        transcript.extend(
            [
                "",
                f"W{i}  /  {bundle}",
                f"$ importer --user north import {bundle}",
                f"$ importer --user north case {dataset} --checkpoints --json",
            ]
        )
        for observed, point in zip(snapshots, key["checkpoints"], strict=True):
            assert datetime.fromisoformat(observed["as_of"]) == datetime.fromisoformat(
                point["as_of"]
            )
            assert observed["reason"] == point["reason"]
            assert set(point["required"]) <= observed["claims"].keys()
            assert not set(point["forbidden"]).intersection(observed["claims"])
            ids = sorted(row["source_id"] for row in observed["evidence"])
            assert ids == sorted(point["evidence"])
            assert all(row["raw_reference"] for row in observed["evidence"])
            c = observed["counts"]
            transcript.extend(
                [
                    f"  {observed['as_of'][11:19]}  {observed['reason']}  {observed['decision']}",
                    f"  Observed reads {c['successful_reads']}  |  linked attempts {c['linked_attempts']}  |  linked reads {c['linked_reads']}  |  denials {c['denied_attempts']}  |  escalations {c['escalations']}",
                    "  Evidence  " + " ".join(ids),
                ]
            )
        for link in snapshots[-1]["links"]:
            detail = link["reasons"] or link["matched"]
            transcript.append(f"  {link['kind']}  {link['status']}  " + ", ".join(detail))
        transcript.extend(
            ["  " + snapshots[-1]["explanation"], "  Next  " + snapshots[-1]["next_record"]]
        )

    def comparable(snapshot):
        return {
            **{
                k: v
                for k, v in snapshot.items()
                if k not in {"analysis_id", "dataset_id", "evidence"}
            },
            "evidence": [
                {k: v for k, v in item.items() if k != "raw_reference"}
                for item in snapshot["evidence"]
            ],
        }

    for index in range(3):
        assert (comparable(decisions[0][index]) == comparable(decisions[1][index])) == (index < 2)
    transcript += ["", "Limits", *decisions[0][-1]["limits"]]
    output = "\n".join(transcript) + "\n"
    assert all(value not in output for key, value in env.items() if key.endswith("_PASSWORD"))
    if args.record:
        REPORT.parent.mkdir(exist_ok=True)
        REPORT.write_text(output, encoding="utf-8", newline="\n")
    else:
        assert REPORT.read_text(encoding="utf-8") == output, (
            "The recorded synthetic transcript changed"
        )
    print(
        "Matched W1 through W4 at all 12 checkpoints, including paired visibility and scope denial."
    )


if __name__ == "__main__":
    main()
