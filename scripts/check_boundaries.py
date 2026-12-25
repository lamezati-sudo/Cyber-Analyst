"""Verify deployed controls using only the disposable synthetic Compose project."""

import io
import json
import os
import secrets
import subprocess
import tarfile
from pathlib import Path

from check_stack import SESSION, Browser, require
from setup_lab import NAMES

ROOT = Path(__file__).resolve().parents[1]


def compose(*args: str, query: str = "") -> bytes:
    result = subprocess.run(
        ["docker", "compose", *args],
        cwd=ROOT,
        input=query.encode(),
        capture_output=True,
        check=False,
    )
    require(result.returncode == 0, "Compose boundary check failed")
    return result.stdout + result.stderr if args[0] == "logs" else result.stdout


def grants() -> None:
    # Run under the effective service roles. No row should ever be modified,
    # even if a permission regresses. Roll the test back in all cases.
    sql = """
    BEGIN;
    DO $$
    DECLARE role_name text; relation text;
    BEGIN
      FOREACH role_name IN ARRAY ARRAY['lab_api','lab_import'] LOOP
        FOREACH relation IN ARRAY ARRAY['review_audit','decision_audit','case_notes','case_reports','source_events','quarantine','analyst_records','investigation_files','investigation_pivots','case_journal'] LOOP
          IF has_table_privilege(role_name,relation,'UPDATE,DELETE,TRUNCATE')
             OR has_any_column_privilege(role_name,relation,'UPDATE') THEN
            RAISE EXCEPTION 'Unexpected mutable history';
          END IF;
        END LOOP;
      END LOOP;
    END $$;
    """
    for role in ("lab_api", "lab_import"):
        sql += f"SET LOCAL ROLE {role};\n"
        for table in ("review_audit", "decision_audit"):
            for statement in (
                f"UPDATE {table} SET action='probe' WHERE false",
                f"DELETE FROM {table} WHERE false",
            ):
                sql += f"""
                DO $$ BEGIN
                    {statement};
                    RAISE EXCEPTION 'History modification permitted';
                EXCEPTION WHEN insufficient_privilege THEN NULL;
                END $$;
                """
        sql += "RESET ROLE;\n"
    sql += "ROLLBACK; SELECT 'protected';"
    result = compose(
        "exec",
        "-T",
        "db",
        "psql",
        "-XqAt",
        "-v",
        "ON_ERROR_STOP=1",
        "-U",
        "postgres",
        "-d",
        "lab",
        query=sql,
    )
    require(result.strip() == b"protected", "Audit protection failed")


def main() -> None:
    require(
        os.getenv("COMPOSE_PROJECT_NAME") == "cyber-analyst-ci",
        "Use only the disposable CI project",
    )
    env = dict(
        line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line
    )
    port = int(os.getenv("LAB_PORT", env["LAB_PORT"]))
    browser = Browser(f"http://127.0.0.1:{port}")
    marker = "LAB_MARKER_" + secrets.token_hex(16)
    protected = [marker.encode(), *(env[name].encode() for name in NAMES)]

    def clean(label: str, data: bytes) -> None:
        require(not any(value in data for value in protected), f"Restricted value in {label}")

    grants()
    browser.login({"username": "north", "password": env["NORTH_PASSWORD"]})
    try:
        # Include the actual session identifier in the local leak check only.
        for handler in browser.opener.handlers:
            if hasattr(handler, "cookiejar"):
                protected.extend(
                    c.value.encode() for c in handler.cookiejar if c.name == "lab_session"
                )
        require(len(protected) == len(NAMES) + 2, "Session marker missing")
        queue = json.loads(browser.request("/api/v1/cases", [200]))
        entry = next(q for q in queue["items"] if q["first_signal"] == "cloud")
        path = "/api/v1/cases/" + entry["case_id"]
        pin = entry["analysis_id"]
        saved = json.loads(browser.request(path + "?analysis_id=" + pin, [200]))
        citation = saved["evidence"][0]["raw_reference"]
        note = {
            "analysis_id": pin,
            "body": marker,
            "citations": [citation],
            "assessment": "review_context",
        }
        clean("note response", browser.request(path + "/notes", [201], method="POST", body=note))
        require(
            marker.encode() in browser.request(path + "/notes?analysis_id=" + pin, [200]),
            "Marker never saved",
        )
        clean(
            "validation error",
            browser.request(path + "/notes", [422], method="POST", body={**note, "author": marker}),
        )
        clean("invalid query", browser.request(path + "?as_of=" + marker, [422]))
        clean("missing file", browser.request("/missing-asset?trace=" + marker, [404]))
        for fmt in ("json", "markdown"):
            result = browser.request(
                path + "/exports", [200], method="POST", body={"analysis_id": pin, "format": fmt}
            )
            require(
                b"review_context" in result and citation.encode() in result,
                "Missing authorized citations",
            )
            clean(fmt, result)
        clean("case response", browser.request(path + "?analysis_id=" + pin, [200]))
    finally:
        browser.request(SESSION, [204], method="DELETE")
    clean("signed-out error", browser.request(path + "/notes", [401], method="POST", body=note))
    # Read actual nginx assets in memory, including the static sign-in page.
    archive = compose("exec", "-T", "web", "tar", "-C", "/usr/share/nginx/html", "-cf", "-", ".")
    with tarfile.open(fileobj=io.BytesIO(archive)) as files:
        assets = [member.name for member in files if member.isfile()]
    require(
        all(
            any(name.endswith(suffix) for name in assets)
            for suffix in ("index.html", "signin.html", ".js", ".css")
        ),
        "Missing deployed assets",
    )
    clean("frontend build", archive)
    logs = compose("logs", "--no-color", "db", "bootstrap", "api", "web")
    require(
        all(tag in logs for tag in (b"api-", b"db-", b"bootstrap-", b"web-")),
        "Incomplete service log capture",
    )
    clean("service logs", logs)
    print(
        f"Audit privileges, error handling, exports, four service logs and {len(assets)} frontend files passed."
    )


if __name__ == "__main__":
    main()
