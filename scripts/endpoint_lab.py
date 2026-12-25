"""Authenticated endpoint import or archived handoff on the local Docker stack."""

import argparse
import getpass
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.identity.handoff import TIMES  # noqa: E402


def run(user, password, action, through, pause=None):
    mounts = []
    for feature in ("identity", "endpoint"):
        for relative in (f"backend/{feature}", f"config/{feature}.json", f"fixtures/{feature}"):
            target = "/srv/" if relative.startswith("backend/") else "/endpoint-lab/"
            mounts.extend(["--volume", f"{ROOT / relative}:{target}{relative}:ro"])
    return subprocess.run(
        [
            "docker",
            "compose",
            "--progress",
            "quiet",
            "run",
            "--rm",
            "--no-deps",
            "-T",
            *mounts,
            "--entrypoint",
            "python",
            "importer",
            "-m",
            "backend.endpoint.archive",
            action,
            "--user",
            user,
            "--through",
            through,
            *(["--pause", str(pause)] if pause else []),
        ],
        cwd=ROOT,
        input=(password + "\n").encode(),
        capture_output=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["save", "show"])
    parser.add_argument("--through", choices=TIMES, default=TIMES[1])
    parser.add_argument("--user", default="north")
    parser.add_argument("--json", action="store_true")
    parser.add_argument("--pause", type=int, help="Pause after N newly committed batches")
    args = parser.parse_args()
    if args.pause is not None and (args.pause <= 0 or args.action != "save"):
        parser.error("Use a positive batch count with save")
    result = run(
        args.user, getpass.getpass("Local lab password: "), args.action, args.through, args.pause
    )
    if result.returncode:
        parser.exit(2, "Check Docker, analyst access, input integrity and saved cutoff.\n")
    data = json.loads(result.stdout)
    if args.json:
        sys.stdout.buffer.write(result.stdout)
    elif data["paused"]:
        print("Checkpoint saved. Run save again without --pause to resume.")
    else:
        sys.stdout.buffer.write(data["markdown"].encode())


if __name__ == "__main__":
    main()
