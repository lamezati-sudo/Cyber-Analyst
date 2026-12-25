"""Versioned catalog, selectors, cases, queue updates and analyst audit records."""

from alembic import op

from app.catalog_v1 import RULES, VERSION
from app.storage_v4 import audit, cases, catalog, items, selectors, updates

revision = "006"
down_revision = "005"
tables = (catalog, selectors, cases, audit, updates, items)


def upgrade() -> None:
    for table in tables:
        table.create(op.get_bind())
    op.get_bind().execute(
        catalog.insert(), [dict(rule=k, version=VERSION, definition=v) for k, v in RULES.items()]
    )


def downgrade() -> None:
    for table in reversed(tables):
        table.drop(op.get_bind())
