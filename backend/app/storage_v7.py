"""Revision 011. Analyst projections, scoped time index and append-only handoffs."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID

from app.storage_v1 import TS
from app.storage_v2 import SNAPSHOT, fk, snapshot_table
from app.storage_v6 import metadata as metadata

files = snapshot_table(
    "investigation_files",
    fk(SNAPSHOT, "published_decisions", SNAPSHOT),
    sa.UniqueConstraint("organization_id", "dataset_id"),
    sa.Column("document", JSONB, nullable=False),
)

pivots = snapshot_table(
    "investigation_pivots",
    fk(SNAPSHOT, files.name, SNAPSHOT),
    sa.Column("kind", sa.String(24), primary_key=True),
    sa.Column("term", sa.String(500), primary_key=True),
    sa.Column("ref", sa.String(128), primary_key=True),
    sa.Column("at", TS, nullable=False),
)
sa.Index(
    "ix_investigation_lookup", pivots.c.organization_id, pivots.c.kind, pivots.c.term, pivots.c.at
)
sa.Index("ix_investigation_window", pivots.c.organization_id, pivots.c.at)

journal = snapshot_table(
    "case_journal",
    fk(SNAPSHOT, files.name, SNAPSHOT),
    sa.Column("case_id", UUID, primary_key=True),
    sa.Column("revision", sa.Integer, primary_key=True),
    sa.CheckConstraint("revision > 0"),
    sa.Column("actor", sa.ForeignKey("users.id"), nullable=False),
    sa.Column("owner", sa.ForeignKey("users.id"), nullable=False),
    sa.Column("body", JSONB, nullable=False),
    sa.Column("created_at", TS, nullable=False, server_default=sa.func.clock_timestamp()),
)
