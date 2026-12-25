"""Check a frozen lab against a Git checkout, including shallow CI checkouts."""

import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def git(*args: str) -> str:
    return subprocess.check_output(["git", *args], cwd=ROOT, text=True)


def verify() -> None:
    snapshot = json.loads((ROOT / "docs/evaluation/candidate.json").read_bytes())
    result = json.loads((ROOT / "docs/evaluation/results.json").read_bytes())
    timing = json.loads((ROOT / "docs/evaluation/timings.json").read_bytes())
    if not (
        snapshot["candidate"] == result["candidate_commit"] == timing["candidate_commit"]
        and snapshot["seeds"] == result["seeds"]
        and snapshot["policy"] == result["policy_version"]
        and timing["run_id"] == result["run_id"]
    ):
        raise SystemExit("Candidate, deterministic results and timing records disagree")
    paths = snapshot["objects"]
    if not paths or "backend/app" not in paths or "config/lab-policy.json" not in paths:
        raise SystemExit("Incomplete candidate manifest")
    actual = {}
    for line in git("ls-tree", "HEAD", "--", *paths).splitlines():
        meta, path = line.split("\t", 1)
        actual[path] = meta.split()[-1]
    if actual != paths or git("status", "--porcelain", "--untracked-files=all", "--", *paths):
        raise SystemExit(
            "Frozen files differ. Evaluate the recorded candidate or freeze a new one."
        )
    print("Verified", len(paths), "frozen inputs for", snapshot["candidate"])


if __name__ == "__main__":
    verify()
