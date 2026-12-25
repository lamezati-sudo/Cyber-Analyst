"""CI-only authenticated append, reread, redaction, isolation and replay checks."""

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))

from backend.identity.handoff import history, inputs, render  # noqa: E402
from check_stack import SESSION, Browser  # noqa: E402
from identity_lab import ROOT, TIMES, run  # noqa: E402


def main():
    if os.environ.get("COMPOSE_PROJECT_NAME") != "cyber-analyst-ci":
        raise RuntimeError("Use the disposable CI project")
    env = dict(
        line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line
    )
    catalog, events = inputs(ROOT, TIMES[-1])
    expected = history(events, catalog["scope"], TIMES[-1])

    def call(action, through):
        result = run("north", env["NORTH_PASSWORD"], action, through)
        if result.returncode:
            raise RuntimeError("Identity archive check failed")
        for secret in (
            env["NORTH_PASSWORD"].encode(),
            b"accessKeyId",
            b"ASIA",
            b"sessionToken",
            b"secretAccessKey",
        ):
            assert secret not in result.stdout + result.stderr
        return json.loads(result.stdout)

    for action in ("save", "show"):
        denied = run("south", env["SOUTH_PASSWORD"], action, TIMES[-1])
        assert (
            denied.returncode == 2
            and not denied.stdout
            and b"Identity archive unavailable" in denied.stderr
        )
    first = call("save", TIMES[1])
    full = call("save", TIMES[-1])
    assert full[:2] == first == call("show", TIMES[1])
    assert full == call("save", TIMES[-1])
    assert full == [dict(report=r, markdown=render([r])) for r in expected]
    counts = subprocess.check_output(
        [
            "docker",
            "compose",
            "exec",
            "-T",
            "db",
            "psql",
            "-U",
            "postgres",
            "-d",
            "lab",
            "-Atc",
            """SELECT count(*),count(DISTINCT organization_id),count(DISTINCT dataset_id)
        FROM normalized_events WHERE parser_version='saml-lab-1.0';
        SELECT count(*) FROM analyses WHERE rule_version='saml-lab-1.0';""",
        ],
        cwd=ROOT,
    )
    assert counts.splitlines() == [b"38|1|1", b"4"]
    # A new feed must not invalidate the browser's complete source list.
    port = os.environ.get("LAB_PORT", env["LAB_PORT"])
    browser = Browser(f"http://127.0.0.1:{port}")
    browser.login({"username": "north", "password": env["NORTH_PASSWORD"]})
    try:
        body = browser.request("/api/v1/sources?limit=100", [200])
        (delivery,) = [
            row for row in json.loads(body)["items"] if row["parser_version"] == "saml-lab-1.0"
        ]
        assert {s["source"]: s["accepted"] for s in delivery["sources"]} == {
            "cloud": 30,
            "signins": 2,
            "directory": 1,
            "mapping": 2,
            "resolution": 1,
            "bucket": 1,
            "trust": 1,
        }
        for marker in (
            b"accessKeyId",
            b"ASIA",
            b"sessionToken",
            b"secretAccessKey",
            b"issuer_alias",
        ):
            assert marker not in body
    finally:
        browser.request(SESSION, [204], method="DELETE")
    print("Identity archive passed. 38 observations, four stable handoffs and reader denied.")


if __name__ == "__main__":
    main()
