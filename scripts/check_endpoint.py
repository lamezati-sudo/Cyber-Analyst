"""Check file recovery, deduplication, privileges and API compatibility in disposable CI."""

import json
import os
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from backend.endpoint.handoff import render  # noqa: E402
from backend.endpoint.replay import investigate  # noqa: E402
from backend.endpoint.sources import VERSION  # noqa: E402
from check_stack import SESSION, Browser  # noqa: E402
from endpoint_lab import ROOT, TIMES, run  # noqa: E402


def counts():
    return subprocess.check_output(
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
            f"""
        SELECT count(*),count(DISTINCT organization_id),count(DISTINCT dataset_id)
            FROM normalized_events WHERE parser_version='{VERSION}';
        SELECT count(*) FROM analyses WHERE rule_version='{VERSION}';
        SELECT count(*),sum(duplicate) FROM import_runs WHERE parser_version='{VERSION}';""",
        ],
        cwd=ROOT,
    ).splitlines()


def main():
    if os.getenv("COMPOSE_PROJECT_NAME") != "cyber-analyst-ci":
        raise RuntimeError("Use the disposable CI project")
    env = dict(s.split("=", 1) for s in (ROOT / ".env").read_text().splitlines() if "=" in s)
    pwd = env["NORTH_PASSWORD"]

    def call(action, cutoff=TIMES[1], pause=None, user="north", deny=False):
        result = run(user, env[user.upper() + "_PASSWORD"], action, cutoff, pause)
        for marker in (
            pwd.encode(),
            b"CommandLine",
            b"TargetFilename",
            b"ProcessGuid",
            b"ASIA",
            b"secretAccessKey",
        ):
            assert marker not in result.stdout + result.stderr
        if deny:
            assert (
                result.returncode == 2
                and not result.stdout
                and b"Endpoint archive unavailable" in result.stderr
            )
            return None
        if result.returncode:
            raise RuntimeError("Endpoint command failed")
        return json.loads(result.stdout)

    if counts()[0] == b"0|0|0":
        paused = call("save", pause=6)
        assert paused["paused"] and counts() == [b"7|1|1", b"0", b"6|0"]
        call("show", deny=True)
        print("Stopped midway through Sysmon after seven rows. No premature handoff.", flush=True)
    first = call("save")
    if first["batches"]:
        assert [b["added"] for b in first["batches"]] == [2, 1]
        assert first["batches"][-1]["duplicates"] == 1
    for action in ("save", "show"):
        call(action, user="south", deny=True)
    later = call("save", TIMES[2])
    original = call("show")
    assert original == call("save") and not original["batches"] and not later["batches"]
    for cutoff, result in ((TIMES[1], first), (TIMES[1], original), (TIMES[2], later)):
        expected = investigate(ROOT, cutoff)
        assert result["report"] == expected and result["markdown"] == render(expected)
    assert counts() == [b"10|1|1", b"2", b"8|1"]
    port = os.getenv("LAB_PORT", env["LAB_PORT"])
    browser = Browser(f"http://127.0.0.1:{port}")
    browser.login({"username": "north", "password": pwd})
    try:
        body = browser.request("/api/v1/sources?limit=100", [200])
        (delivery,) = [d for d in json.loads(body)["items"] if d["parser_version"] == VERSION]
        assert {s["source"]: s["accepted"] for s in delivery["sources"]} == {
            "sysmon": 4,
            "sensor": 1,
            "inventory": 1,
            "dhcp": 1,
            "conn": 2,
            "dns": 1,
        }
        assert all(marker not in body for marker in (b"ProcessGuid", b"CommandLine", b"sample.lab"))
    finally:
        browser.request(SESSION, [204], method="DELETE")
    print("Endpoint resume, rotation, source counts, reader denial and two handoffs passed.")


if __name__ == "__main__":
    main()
