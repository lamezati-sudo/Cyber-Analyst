"""Enroll the optional relief analyst in the local synthetic lab."""

import getpass
import subprocess
from pathlib import Path


def enroll(password):
    subprocess.run(
        [
            "docker",
            "compose",
            "run",
            "--rm",
            "--no-deps",
            "-T",
            "bootstrap",
            "python",
            "-m",
            "app.partner",
        ],
        cwd=Path(__file__).resolve().parents[1],
        input=(password + "\n").encode(),
        check=True,
    )


if __name__ == "__main__":
    enroll(getpass.getpass("New password for relief (24 to 128 characters): "))
