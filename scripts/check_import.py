"""End-to-end importer smoke check for an isolated Compose lab. No credentials in argv."""

import json
import os
import subprocess
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
KEY = "3d28ef10c64185bb"


def main() -> None:
    if os.getenv("COMPOSE_PROJECT_NAME") != "cyber-analyst-ci":
        raise RuntimeError("Run only against the disposable CI project")
    settings = dict(
        line.split("=", 1)
        for line in (ROOT / ".env").read_text().splitlines()
        if "=" in line and not line.startswith("#")
    )

    def invoke(user: str, *args: str, code: int = 0) -> dict:
        password = settings[user.upper() + "_PASSWORD"]
        reply = subprocess.run(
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
                *args,
            ],
            cwd=ROOT,
            input=password + "\n",
            text=True,
            capture_output=True,
        )
        if reply.returncode != code or password in reply.stdout + reply.stderr:
            raise RuntimeError("Unexpected importer status or credential disclosure")
        if code:
            assert not reply.stdout and '"error"' in reply.stderr
            return {}
        return json.loads(reply.stdout)

    first = invoke("north", "import", KEY, "--batch-size", "2")
    assert first["accepted"] == 6 and first["checkpoint"] == 6
    repeated = invoke("north", "import", KEY)
    assert repeated["accepted"] == 0 and repeated["duplicate"] == 6
    detail = (first["dataset_id"], first["example_reference"])
    records = invoke("north", "list", first["dataset_id"])["records"]
    assert len(records) == 6 and records[0]["reference"] == first["example_reference"]
    meta = invoke("north", "inspect", *detail)
    assert meta["run_id"] == first["run_id"] and "content_base64" not in meta
    assert meta["projections"][0]["parser_version"] == "lab-v1.1"
    invoke("south", "inspect", *detail, "--raw", code=2)
    invoke("south", "import", KEY, code=2)
    native = invoke("north", "import", "5a30000000000001", "--examples")
    assert native["accepted"] == 4
    status = invoke("north", "health", native["dataset_id"])
    assert status["status"] == "complete" and status["parser_version"] == "s3-v1.0"
    sources = {item["source"]: item for item in status["sources"]}
    assert sources["s3_management"]["observations"] == 1
    assert sources["cloudtrail"]["observations"] == 3
    assert any(c["status"] == "covered_empty" for c in sources["cloudtrail"]["intervals"])
    invoke("south", "health", native["dataset_id"], code=2)
    alerts = invoke("north", "import", "5a30000000000002", "--examples")
    assert alerts["accepted"] == 3
    privileges = subprocess.check_output(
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
            """SELECT has_table_privilege('lab_api','source_events','SELECT')
                OR EXISTS (
                    SELECT 1 FROM unnest(ARRAY['claims','decision_snapshots','findings',
                        'claim_revisions','claim_evidence','analyst_records',
                        'selector_history','queue_updates','case_items','investigation_cases',
                        'rule_catalog','decision_audit','published_decisions']) AS item(name)
                    WHERE has_table_privilege('lab_api',name,'SELECT')
                       OR has_table_privilege('lab_import',name,'UPDATE,DELETE,TRUNCATE')
                )
                OR has_table_privilege('lab_import','rule_catalog','INSERT')
                OR has_table_privilege('lab_api','review_queue','INSERT,UPDATE,DELETE')
                OR NOT has_table_privilege('lab_api','review_snapshots','SELECT')
                OR NOT has_table_privilege('lab_api','review_evidence','SELECT')
                OR has_table_privilege('lab_api','review_states','INSERT,UPDATE,DELETE')
                OR has_table_privilege('lab_api','review_audit','SELECT,UPDATE,DELETE,TRUNCATE')
                OR has_table_privilege('lab_api','case_notes','UPDATE,DELETE,TRUNCATE')
                OR has_table_privilege('lab_api','case_reports','UPDATE,DELETE,TRUNCATE')
                OR has_column_privilege('lab_import','case_notes','body','SELECT')
                OR has_table_privilege('lab_import','case_reports','UPDATE,DELETE,TRUNCATE')
                OR has_table_privilege('lab_api','normalized_events','SELECT')
                OR has_table_privilege('lab_api','quarantine','SELECT')
                OR has_table_privilege('lab_api','import_runs','SELECT')
                OR has_table_privilege('lab_import','source_events','UPDATE,DELETE,TRUNCATE')
                OR has_table_privilege('lab_import','quarantine','UPDATE,DELETE,TRUNCATE')""",
        ],
        cwd=ROOT,
        text=True,
    )
    assert privileges.strip() == "f"
    print("Import, replay, protected inspection, reader denial and database grants passed.")


if __name__ == "__main__":
    main()
