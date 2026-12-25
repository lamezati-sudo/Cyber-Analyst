"""Versioned findings, material claim revisions and historical handoffs."""

from alembic import op

from app.storage_v3 import annotations, claims, evidence, findings, revisions, snapshots

revision = "005"
down_revision = "004"
tables = (claims, snapshots, findings, revisions, evidence, annotations)


def upgrade() -> None:
    for table in tables:
        table.create(op.get_bind())


def downgrade() -> None:
    for table in reversed(tables):
        table.drop(op.get_bind())
