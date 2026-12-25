"""Revision 005. Immutable decisions, claim transitions and analyst records."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

from app.storage_v1 import SCOPE, TS, scoped
from app.storage_v2 import SNAPSHOT, fk, snapshot_table
from app.storage_v2 import metadata as metadata

claims = sa.Table(
    "claims",
    metadata,
    *scoped(),
    sa.Column("id", UUID, primary_key=True),
    fk(SCOPE, "datasets", ("organization_id", "id")),
    sa.Column("kind", sa.String(48), nullable=False),
    sa.Column("subject", sa.Text, nullable=False),
    sa.UniqueConstraint(*SCOPE, "kind", "subject"),
)

snapshots = snapshot_table(
    "decision_snapshots",
    sa.Column("report", JSONB, nullable=False),
    sa.Column("states", JSONB, nullable=False),
)

findings = snapshot_table(
    "findings",
    sa.Column("id", UUID, primary_key=True),
    fk(SNAPSHOT, snapshots.name, SNAPSHOT),
    sa.Column("decision", sa.Text, nullable=False),
    sa.Column("reason", sa.Text, nullable=False),
    sa.Column("status", sa.String(16), nullable=False),
)

revisions = snapshot_table(
    "claim_revisions",
    sa.Column("claim_id", UUID, primary_key=True),
    fk((*SCOPE, "claim_id"), claims.name, (*SCOPE, "id")),
    fk(SNAPSHOT, snapshots.name, SNAPSHOT),
    sa.Column("sequence", sa.Integer, nullable=False),
    sa.Column("parent", sa.Integer),
    sa.Column("previous", JSONB(none_as_null=True)),
    sa.Column("current", JSONB, nullable=False),
    sa.Column("transition", sa.String(64), nullable=False),
    sa.UniqueConstraint(*SCOPE, "claim_id", "sequence"),
    sa.UniqueConstraint(*SCOPE, "claim_id", "transition"),
    fk((*SCOPE, "claim_id", "parent"), "claim_revisions", (*SCOPE, "claim_id", "sequence")),
    sa.CheckConstraint("sequence > 0 AND (parent IS NULL OR parent < sequence)"),
)

evidence = snapshot_table(
    "claim_evidence",
    sa.Column("claim_id", UUID, primary_key=True),
    sa.Column("raw_id", UUID, primary_key=True),
    sa.Column("role", sa.String(16), primary_key=True),
    sa.CheckConstraint("role IN ('evidence','conflicts')"),
    fk((*SNAPSHOT, "claim_id"), revisions.name, (*SNAPSHOT, "claim_id")),
    fk((*SNAPSHOT, "raw_id"), "observations", (*SNAPSHOT, "raw_id")),
)

annotations = snapshot_table(
    "analyst_records",
    sa.Column("id", UUID, primary_key=True),
    fk(SNAPSHOT, snapshots.name, SNAPSHOT),
    sa.Column("author", sa.ForeignKey("users.id"), nullable=False),
    sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
    sa.Column("kind", sa.String(16), nullable=False),
    sa.CheckConstraint("kind IN ('note','handoff')"),
    sa.Column("content", JSONB, nullable=False),
)
