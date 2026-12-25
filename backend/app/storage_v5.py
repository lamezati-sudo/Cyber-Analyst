"""Migration 007. Only ordinary case runs publish decisions to the reviewer API."""

import sqlalchemy as sa

from app.storage_v1 import TS
from app.storage_v2 import SNAPSHOT, fk, snapshot_table
from app.storage_v4 import metadata as metadata

published = snapshot_table(
    "published_decisions",
    fk(SNAPSHOT, "decision_snapshots", SNAPSHOT),
    sa.Column("published_at", TS, nullable=False, server_default=sa.func.clock_timestamp()),
)
