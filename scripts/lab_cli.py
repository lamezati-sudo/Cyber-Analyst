"""Run authenticated checks without printing credentials or sending them as arguments."""

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def invoke(*command: str, user: str = "north", denied: bool = False, note: str = ""):
    if os.getenv("COMPOSE_PROJECT_NAME") != "cyber-analyst-ci":
        raise RuntimeError("Use a disposable cyber-analyst-ci project")
    env = dict(
        line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line
    )
    return run_cli(user, env[user.upper() + "_PASSWORD"], *command, denied=denied, note=note)


def run_cli(user: str, password: str, *command: str, denied: bool = False, note: str = ""):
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
        capture_output=True,
        input=(password + "\n" + note + "\n").encode("utf-8"),
    )
    if result.returncode != (2 if denied else 0):
        raise RuntimeError("Unexpected case CLI status")
    if denied:
        assert not result.stdout and b'"error"' in result.stderr
        return None
    if command[0] == "export" and "markdown" in command:
        return result.stdout
    return json.loads(result.stdout)
