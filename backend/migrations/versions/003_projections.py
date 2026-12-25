"""Create projections tables with organization and dataset scope."""

from alembic import op

from app.storage_v1 import coverage, deployments, normalized

revision = "003"
down_revision = "002"
tables = (normalized, coverage, deployments)


def upgrade() -> None:
    for table in tables:
        table.create(op.get_bind())


def downgrade() -> None:
    for table in reversed(tables):
        table.drop(op.get_bind())
