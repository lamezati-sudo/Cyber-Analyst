"""Publish a synthetic detection review. No credentials in command arguments."""

import argparse
import getpass
import json
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def publish(user, password, case, collision=False, *, demo=False):
    mounts = []
    for relative in (
        "backend/identity",
        "backend/endpoint",
        "backend/detection",
        "config/detection.json",
        "benchmarks/identity/generate.py",
        "benchmarks/endpoint/generate.py",
        "benchmarks/detection/generate.py",
    ):
        mounts.extend(["--volume", f"{ROOT / relative}:/srv/{relative}:ro"])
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
            "backend.detection.archive",
            "--user",
            user,
            str(case),
            *(["--demo"] if demo else []),
            *(["--collision"] if collision else []),
        ],
        input=(password + "\n").encode(),
        capture_output=True,
        cwd=ROOT,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    choice = parser.add_mutually_exclusive_group()
    choice.add_argument(
        "--demo", action="store_true", help="Publish the multi-source NovaBank investigation"
    )
    choice.add_argument("--case", type=int, choices=range(1, 19), default=13)
    parser.add_argument("--user", default="north")
    args = parser.parse_args()
    result = publish(args.user, getpass.getpass("Local lab password: "), args.case, demo=args.demo)
    if result.returncode:
        parser.exit(2, "Check the local Docker stack, analyst access and saved version.\n")
    print(json.dumps(json.loads(result.stdout), indent=2))


if __name__ == "__main__":
    main()
