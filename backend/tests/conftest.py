"""The two database suites each start with a fresh synthetic catalog."""

import os
import secrets
from collections.abc import Iterator

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from app.cli import seed
from app.database import create_engine

PASSWORDS = {name: secrets.token_urlsafe(32) for name in ("north", "south")}


@pytest.fixture(scope="module")
def db() -> Iterator[sa.Engine]:
    if os.environ.get("DB_NAME") != "lab_test":
        pytest.fail("Set DB_NAME=lab_test on a disposable PostgreSQL server")
    cfg = Config("alembic.ini")
    command.upgrade(cfg, "head")
    command.upgrade(cfg, "head")
    command.check(cfg)
    engine = create_engine()
    with engine.begin() as conn:
        # The test runner owns this isolated database. Never touch a demo workspace.
        if conn.scalar(sa.text("SELECT current_database()")) != "lab_test":
            pytest.fail("Incorrect test database")
        conn.execute(
            sa.text(
                "TRUNCATE organizations, users, memberships, integrations, datasets, sessions CASCADE"
            )
        )
        seed(conn, PASSWORDS)
        seed(conn, PASSWORDS)
    yield engine
    engine.dispose()
