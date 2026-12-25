"""Scoped identifiers, observations and alternative relationships."""

from alembic import op

from app.storage_v2 import analyses, entities, observations, references, relationships

revision = "004"
down_revision = "003"
tables = (analyses, entities, observations, relationships, references)


def upgrade() -> None:
    for table in tables:
        table.create(op.get_bind())


def downgrade() -> None:
    for table in reversed(tables):
        table.drop(op.get_bind())
