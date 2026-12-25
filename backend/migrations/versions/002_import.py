"""Create import tables with organization and dataset scope."""

from alembic import op

from app.storage_v1 import events, quarantine, runs

revision = "002"
down_revision = "001"
tables = (runs, events, quarantine)


def upgrade() -> None:
    for table in tables:
        table.create(op.get_bind())


def downgrade() -> None:
    for table in reversed(tables):
        table.drop(op.get_bind())
