"""Save synthetic identity handoffs or read previously archived revisions."""

import argparse
import getpass
import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
from backend.identity.handoff import TIMES  # noqa: E402


def run(user, password, action, through):
    mounts = []
    for path, location in (
        ("backend/identity", "/srv/identity"),
        ("config/identity.json", "/identity-lab/config/identity.json"),
        ("fixtures/identity", "/identity-lab/fixtures/identity"),
    ):
        mounts.extend(["--volume", f"{ROOT / path}:{location}:ro"])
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
            "identity.archive",
            action,
            "--user",
            user,
            "--through",
            through,
        ],
        input=(password + "\n").encode(),
        cwd=ROOT,
        capture_output=True,
    )


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=["save", "show"])
    parser.add_argument("--user", default="north")
    parser.add_argument("--through", choices=TIMES, default=TIMES[-1])
    parser.add_argument("--json", action="store_true")
    args = parser.parse_args()
    result = run(args.user, getpass.getpass("Local lab password: "), args.action, args.through)
    if result.returncode:
        parser.exit(
            2, "Check Docker, local analyst credentials, pinned inputs and archived revisions.\n"
        )
    if args.json:
        sys.stdout.buffer.write(result.stdout)
    else:
        sys.stdout.buffer.write(json.loads(result.stdout)[-1]["markdown"].encode())


if __name__ == "__main__":
    main()
