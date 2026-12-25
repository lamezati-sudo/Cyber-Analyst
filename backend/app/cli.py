"""Local bootstrap. Never print generated credentials."""

import argparse
import os
from uuid import NAMESPACE_URL, UUID, uuid5

import sqlalchemy as sa
from alembic import command
from alembic.config import Config
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError

from app.database import create_engine, datasets, integrations, memberships, organizations, users

DEMO = (
    ("north", "NovaBank Lab", "Portal summary request", "analyst"),
    ("south", "Harbor Lab", "Statement export review", "reader"),
)


def stable_id(name: str) -> UUID:
    return uuid5(NAMESPACE_URL, "urn:cyber-analyst:lab:" + name)


def seed(conn: sa.Connection, passwords: dict[str, str]) -> None:
    if len(set(passwords.values())) != 2 or any(len(s) < 24 for s in passwords.values()):
        raise ValueError("Generate distinct demo credentials with the local setup script.")
    conn.execute(sa.text("LOCK TABLE organizations IN SHARE ROW EXCLUSIVE MODE"))
    hasher = PasswordHasher()
    if conn.scalar(sa.select(sa.func.count()).select_from(organizations)):
        # Only accept a complete prior bootstrap. Never adopt or repair existing accounts.
        for name, org, _, _ in DEMO:
            org_id, user_id = stable_id(org), stable_id(name)
            found = conn.scalar(
                sa.select(users.c.password_hash)
                .select_from(users.join(memberships).join(organizations))
                .where(
                    organizations.c.is_demo,
                    organizations.c.id == org_id,
                    organizations.c.name == org,
                    users.c.id == user_id,
                    users.c.username == name,
                )
            )
            if not found:
                raise RuntimeError("Existing workspace is not this demo. No data changed.")
            try:
                hasher.verify(found, passwords[name])
            except VerificationError:
                raise RuntimeError(
                    "Restore the original demo credentials. No data changed."
                ) from None
        return
    if conn.scalar(sa.select(sa.func.count()).select_from(users)):
        raise RuntimeError("Refusing to seed existing accounts.")
    for name, org, summary, role in DEMO:
        org_id, user_id = stable_id(org), stable_id(name)
        conn.execute(organizations.insert().values(id=org_id, name=org, is_demo=True))
        conn.execute(
            users.insert().values(
                id=user_id,
                username=name,
                display_name="Alex Morgan",
                password_hash=hasher.hash(passwords[name]),
            )
        )
        conn.execute(
            memberships.insert().values(organization_id=org_id, user_id=user_id, role=role)
        )
        conn.execute(
            integrations.insert().values(
                organization_id=org_id, id=stable_id("import"), name="Synthetic import"
            )
        )
        conn.execute(
            datasets.insert().values(
                organization_id=org_id,
                id=stable_id("sample"),
                integration_id=stable_id("import"),
                case_label="Case 014",
                summary=summary,
            )
        )


def grant_import(conn: sa.Connection) -> None:
    # A transaction-local setting keeps the generated password out of DDL text.
    conn.execute(
        sa.text("SELECT set_config('lab.import_password', :password, true)"),
        {"password": os.environ["DB_IMPORT_PASSWORD"]},
    )
    conn.execute(
        sa.text("""
        DO $$
        BEGIN
          IF NOT EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'lab_import') THEN
            CREATE ROLE lab_import LOGIN NOSUPERUSER NOCREATEDB NOCREATEROLE;
          END IF;
          EXECUTE format('ALTER ROLE lab_import PASSWORD %L',current_setting('lab.import_password'));
        END $$;
        GRANT SELECT,INSERT ON investigation_files, investigation_pivots TO lab_import;
        GRANT SELECT ON investigation_files, investigation_pivots TO lab_api;
        GRANT SELECT,INSERT ON case_journal TO lab_api;
        GRANT SELECT ON users, memberships, integrations TO lab_import;
        GRANT SELECT (id, name) ON organizations TO lab_import;
        GRANT SELECT, INSERT ON analyses, entities, observations, relationships, evidence_references TO lab_import;
        GRANT SELECT, INSERT ON claims, decision_snapshots, findings, claim_revisions, claim_evidence, analyst_records TO lab_import;
        GRANT SELECT ON rule_catalog TO lab_import;
        GRANT SELECT, INSERT ON published_decisions TO lab_import;
        GRANT SELECT ON review_queue, review_snapshots, review_runs, review_inputs TO lab_api;
        GRANT SELECT ON review_evidence, review_states, review_note_index TO lab_api;
        GRANT SELECT ON review_objects TO lab_api,lab_import;
        GRANT SELECT ON review_snapshots, review_queue, review_evidence TO lab_import;
        GRANT SELECT,INSERT ON case_notes TO lab_api;
        GRANT SELECT (organization_id,dataset_id,case_id,analysis_id,id,previous,assessment,citations,created_at) ON case_notes TO lab_import;
        GRANT SELECT,INSERT ON case_reports TO lab_api,lab_import;
        GRANT INSERT ON review_audit TO lab_api,lab_import;
        GRANT SELECT, INSERT ON selector_history, investigation_cases, decision_audit, queue_updates, case_items TO lab_import;
        GRANT SELECT, INSERT ON datasets, import_runs, source_events, quarantine,
            normalized_events, coverage_intervals, deployments TO lab_import;
        GRANT UPDATE (accepted, rejected, duplicate, conflicting, checkpoint, issues, finished_at)
            ON import_runs TO lab_import;
    """)
    )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["bootstrap", "seed-demo"])
    args = parser.parse_args()
    if args.action == "bootstrap":
        command.upgrade(Config("alembic.ini"), "head")
    db = create_engine()
    with db.begin() as conn:
        seed(conn, {name: os.environ[f"{name.upper()}_PASSWORD"] for name, *_ in DEMO})
        if args.action == "bootstrap":
            conn.execute(
                sa.text(
                    "GRANT SELECT ON organizations, users, memberships, datasets, integrations, alembic_version TO lab_api"
                )
            )
            conn.execute(sa.text("GRANT SELECT, INSERT, DELETE ON sessions TO lab_api"))
            grant_import(conn)
    db.dispose()
    print("Demo workspaces ready.")


if __name__ == "__main__":
    main()
