"""Revision 006. Append-only work queue and scoped decision provenance."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

from app.storage_v1 import SCOPE, TS, reference, scoped
from app.storage_v2 import SNAPSHOT, fk, snapshot_table
from app.storage_v3 import annotations, snapshots
from app.storage_v3 import metadata as metadata

catalog = sa.Table(
    "rule_catalog",
    metadata,
    sa.Column("version", sa.String(32), primary_key=True),
    sa.Column("rule", sa.String(48), primary_key=True),
    sa.Column("definition", JSONB, nullable=False),
)

selectors = sa.Table(
    "selector_history",
    metadata,
    *scoped(),
    sa.Column("id", UUID, primary_key=True),
    sa.Column("run_id", UUID, nullable=False),
    reference("run_id", "import_runs"),
    sa.Column("available_at", TS, nullable=False),
    sa.Column("declaration", JSONB, nullable=False),
)
sa.Index(
    "ix_selector_time",
    selectors.c.organization_id,
    selectors.c.dataset_id,
    selectors.c.available_at,
)

cases = sa.Table(
    "investigation_cases",
    metadata,
    *scoped(),
    sa.Column("id", UUID, primary_key=True),
    fk(SCOPE, "datasets", ("organization_id", "id")),
    sa.Column("rule", sa.String(48), nullable=False),
    sa.Column("subject", sa.Text, nullable=False),
    sa.UniqueConstraint(*SCOPE, "rule", "subject"),
    sa.UniqueConstraint(*SCOPE, "id", "rule"),
)

audit = snapshot_table(
    "decision_audit",
    sa.Column("id", UUID, primary_key=True),
    fk(SNAPSHOT, snapshots.name, SNAPSHOT),
    sa.Column("actor", sa.ForeignKey("users.id"), nullable=False),
    sa.Column("action", sa.String(32), nullable=False),
    sa.Column("created_at", TS, server_default=sa.func.clock_timestamp(), nullable=False),
    sa.Column("record_id", UUID),
    fk((*SNAPSHOT, "record_id"), annotations.name, (*SNAPSHOT, "id")),
    sa.Column("content_digest", sa.String(64), nullable=False),
    sa.Column("format", sa.String(32)),
    sa.CheckConstraint(
        "(action='queue_update' AND record_id IS NULL) OR (action IN ('note','handoff') AND record_id IS NOT NULL)"
    ),
)

updates = snapshot_table(
    "queue_updates",
    sa.Column("case_id", UUID, primary_key=True),
    sa.Column("rule", sa.String(48), nullable=False),
    fk((*SCOPE, "case_id", "rule"), cases.name, (*SCOPE, "id", "rule")),
    sa.Column("version", sa.String(32), nullable=False),
    fk(("version", "rule"), catalog.name, ("version", "rule")),
    sa.Column("audit_id", UUID, nullable=False),
    fk((*SNAPSHOT, "audit_id"), audit.name, (*SNAPSHOT, "id")),
    sa.Column("cutoff", TS, nullable=False),
    sa.Column("sequence", sa.Integer, nullable=False),
    sa.Column("state", JSONB, nullable=False),
    sa.UniqueConstraint(*SCOPE, "case_id", "sequence"),
    sa.CheckConstraint("sequence > 0"),
)

items = snapshot_table(
    "case_items",
    sa.Column("case_id", UUID, primary_key=True),
    sa.Column("raw_id", UUID, primary_key=True),
    fk((*SNAPSHOT, "case_id"), updates.name, (*SNAPSHOT, "case_id")),
    fk((*SNAPSHOT, "raw_id"), "observations", (*SNAPSHOT, "raw_id")),
)
