"""Scope every investigation and case revision to a published analysis."""

from alembic import op

from app.storage_v7 import files, journal, pivots

revision = "011"
down_revision = "010"


def upgrade() -> None:
    for table in (files, pivots, journal):
        table.create(op.get_bind())


def downgrade() -> None:
    for table in (journal, pivots, files):
        table.drop(op.get_bind())
