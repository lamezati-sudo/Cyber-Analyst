"""Exercise a session-free recovery on two isolated, synthetic Compose projects."""

import hashlib
import json
import os
import socket
import subprocess
from uuid import uuid4

from check_stack import ME, ROOT, SESSION, Browser, require

SOURCE = "cyber-analyst-ci"
DB = ("exec", "-T", "db")
PSQL = (*DB, "psql", "-U", "postgres", "-d", "lab", "-XqAt", "-v", "ON_ERROR_STOP=1")


def compose(project, *args, data=b"", port=None):
    env = os.environ.copy()
    if port:
        env["LAB_PORT"] = str(port)
    result = subprocess.run(
        ["docker", "compose", "-p", project, "--progress", "quiet", *args],
        cwd=ROOT,
        env=env,
        input=data,
        capture_output=True,
        check=False,
    )
    # Do not expose credentials, database content or errors from a failed restore.
    require(result.returncode == 0, f"Recovery step failed in {project} ({args[0]})")
    return result.stdout


def fingerprint(project):
    # Compare every public table, including binary evidence and paired reports.
    # Sessions are deliberately excluded. Only hashes and counts leave psql.
    rows = compose(
        project,
        *PSQL,
        data=rb"""
        SELECT format($sql$
            SELECT %L, count(*), encode(sha256(convert_to(
                coalesce(string_agg(row_to_json(t)::text, E'\n'
                    ORDER BY row_to_json(t)::text COLLATE "C"), ''), 'UTF8')), 'hex')
            FROM public.%I t
        $sql$, tablename, tablename)
        FROM pg_tables WHERE schemaname='public' AND tablename <> 'sessions'
        ORDER BY tablename
        \gexec
    """,
    )
    counts = {line.split(b"|")[0]: int(line.split(b"|")[1]) for line in rows.splitlines()}
    require(
        all(
            counts.get(t, 0)
            for t in (
                b"source_events",
                b"queue_updates",
                b"decision_snapshots",
                b"case_notes",
                b"case_reports",
                b"decision_audit",
                b"review_audit",
            )
        ),
        "Load the CI exercises, notes and exports before testing recovery",
    )
    return len(counts), hashlib.sha256(rows).digest()


def main():
    require(os.getenv("COMPOSE_PROJECT_NAME") == SOURCE, "Use only the disposable CI project")
    env = dict(
        line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line
    )
    origin = "http://127.0.0.1:" + os.getenv("LAB_PORT", env["LAB_PORT"])
    account = {"username": "north", "password": env["NORTH_PASSWORD"]}
    browser = Browser(origin)
    browser.login(account)
    target = "cyber-restore-" + uuid4().hex
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
    try:
        queue = browser.request("/api/v1/cases", [200])
        require(bool(json.loads(queue)["items"]), "Missing published queue")
        baseline = fingerprint(SOURCE)
        # Use binary pipes. No dump, role password or restored records are written to the checkout.
        archive = compose(
            SOURCE,
            *DB,
            "pg_dump",
            "-U",
            "postgres",
            "-Fc",
            "--exclude-table-data=public.sessions",
            "lab",
        )
        require(archive.startswith(b"PGDMP"), "Expected a PostgreSQL custom archive")
        compose(target, "up", "-d", "--wait", "db", port=port)
        compose(
            target, *PSQL, data=b"CREATE ROLE lab_import LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;"
        )
        compose(
            target,
            *DB,
            "pg_restore",
            "-U",
            "postgres",
            "-d",
            "lab",
            "--exit-on-error",
            "--single-transaction",
            data=archive,
        )
        require(
            compose(target, *PSQL, data=b"SELECT count(*) FROM sessions;").strip() == b"0",
            "Sessions survived the restore",
        )
        compose(target, "up", "--build", "-d", "web", port=port)
        require(fingerprint(target) == baseline, "Restored table data differs")
        # Same loopback host and browser, different port. An old cookie must fail.
        browser.origin = f"http://127.0.0.1:{port}"
        browser.wait_ready()
        browser.request(ME, [401])
        browser.login(account)
        try:
            require(
                json.loads(browser.request("/api/v1/cases", [200])) == json.loads(queue),
                "Restored API queue differs",
            )
        finally:
            browser.request(SESSION, [204], method="DELETE")
        print(
            f"Restored {baseline[0]} tables, preserved report bytes and queue, excluded sessions."
        )
    finally:
        compose(target, "down", "--volumes", "--rmi", "local")


if __name__ == "__main__":
    main()
