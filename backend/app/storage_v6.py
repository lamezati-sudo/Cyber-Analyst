"""Append-only case annotations, frozen export pairs and access events."""

from uuid import UUID as ID
from uuid import uuid4

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

from app.storage_v1 import SCOPE, TS, scoped
from app.storage_v2 import SNAPSHOT, fk, snapshot_table
from app.storage_v5 import metadata as metadata

CASE = (*SNAPSHOT, "case_id")


def record(name: str, *columns: sa.schema.SchemaItem) -> sa.Table:
    return snapshot_table(
        name,
        sa.Column("case_id", UUID, primary_key=True),
        fk((*SCOPE, "case_id"), "investigation_cases", (*SCOPE, "id")),
        fk(SNAPSHOT, "published_decisions", SNAPSHOT),
        sa.Column("id", UUID, primary_key=True),
        sa.Column("author", sa.ForeignKey("users.id"), nullable=False),
        sa.Column("created_at", TS, server_default=sa.func.clock_timestamp(), nullable=False),
        *columns,
    )


notes = record(
    "case_notes",
    sa.Column("previous", UUID),
    sa.UniqueConstraint(*CASE, "previous"),
    fk((*CASE, "previous"), "case_notes", (*CASE, "id")),
    sa.Column("body", sa.Text, nullable=False),
    sa.Column("assessment", sa.String(32), nullable=False),
    sa.Column("citations", JSONB, nullable=False),
    sa.CheckConstraint(
        "length(body) between 1 and 2000 AND jsonb_array_length(citations) between 1 and 20"
    ),
)

reports = record(
    "case_reports",
    sa.Column("json_bytes", sa.LargeBinary, nullable=False),
    sa.Column("markdown_bytes", sa.LargeBinary, nullable=False),
)

access = sa.Table(
    "review_audit",
    metadata,
    *scoped(),
    fk(SCOPE, "datasets", ("organization_id", "id")),
    sa.Column("id", UUID, primary_key=True),
    sa.Column("actor", sa.ForeignKey("users.id"), nullable=False),
    sa.Column("action", sa.String(32), nullable=False),
    sa.Column("created_at", TS, server_default=sa.func.clock_timestamp(), nullable=False),
    sa.Column("analysis_id", UUID),
    sa.Column("case_id", UUID),
    fk((*SCOPE, "case_id"), "investigation_cases", (*SCOPE, "id")),
    fk(SNAPSHOT, "published_decisions", SNAPSHOT),
    sa.Column("target", UUID, nullable=False),
    sa.Column("digest", sa.String(64)),
    sa.CheckConstraint("(analysis_id IS NULL) = (case_id IS NULL)"),
)


def audit(
    conn: sa.Connection,
    org: ID,
    user: ID,
    dataset: ID,
    action: str,
    target: ID,
    analysis: ID | None = None,
    case: ID | None = None,
    digest: str | None = None,
) -> None:
    conn.execute(
        access.insert().values(
            id=uuid4(),
            organization_id=org,
            actor=user,
            dataset_id=dataset,
            action=action,
            target=target,
            analysis_id=analysis,
            case_id=case,
            digest=digest,
        )
    )
