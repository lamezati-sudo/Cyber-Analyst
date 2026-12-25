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
    # Keep the published Web candidate intact. M1 changes just the delivery
    # source type in the app tree and pins the separate identity inputs.
    identity = json.loads((ROOT / "docs/evaluation/m1-inputs.json").read_bytes())
    if (
        identity["base"] != snapshot["candidate"]
        or identity["base_app"] != paths["backend/app"]
        or set(identity["objects"])
        != {
            "backend/app",
            "backend/identity",
            "benchmarks/identity",
            "config/identity.json",
            "fixtures/identity",
        }
    ):
        raise SystemExit("M1 does not extend the recorded Web candidate")
    paths = {**paths, **identity["objects"]}
    endpoint = json.loads((ROOT / "docs/evaluation/m2-inputs.json").read_bytes())
    if endpoint["base_app"] != paths["backend/app"] or set(endpoint["objects"]) != {
        "backend/app",
        "backend/endpoint",
        "benchmarks/endpoint",
        "config/endpoint.json",
        "fixtures/endpoint",
    }:
        raise SystemExit("M2 does not extend the recorded identity candidate")
    paths = {**paths, **endpoint["objects"]}
    detection = json.loads((ROOT / "docs/evaluation/m3-inputs.json").read_bytes())
    if (
        detection["base_app"] != paths["backend/app"]
        or detection["base_ui"] != paths["frontend/src"]
        or set(detection["objects"])
        != {
            "backend/app",
            "frontend/src",
            "backend/detection",
            "benchmarks/detection",
            "config/detection.json",
        }
    ):
        raise SystemExit("M3 does not extend the recorded endpoint candidate")
    paths = {**paths, **detection["objects"]}
    investigation = json.loads((ROOT / "docs/evaluation/m4-inputs.json").read_bytes())
    revised = {"backend/app", "backend/detection", "backend/migrations", "frontend/src"}
    if (
        investigation["previous"] != {key: paths[key] for key in revised}
        or set(investigation["objects"]) != revised
    ):
        raise SystemExit("M4 does not extend the recorded detection candidate")
    paths = {**paths, **investigation["objects"]}
    followup = json.loads((ROOT / "docs/evaluation/w2-inputs.json").read_bytes())
    if followup["previous"] != {"frontend/src": paths["frontend/src"]} or set(
        followup["objects"]
    ) != {"frontend/src", "fixtures/followup"}:
        raise SystemExit("W2 does not extend the recorded investigation candidate")
    paths = {**paths, **followup["objects"]}
    actual = {}
    for line in git("ls-tree", "HEAD", "--", *paths).splitlines():
        meta, path = line.split("\t", 1)
        actual[path] = meta.split()[-1]
    if actual != paths or git("status", "--porcelain", "--untracked-files=all", "--", *paths):
        raise SystemExit(
            "Frozen files differ. Evaluate the recorded candidate or freeze a new one."
        )
    print("Verified", len(paths), "W2 follow-up inputs extending", followup["base"])


if __name__ == "__main__":
    verify()
