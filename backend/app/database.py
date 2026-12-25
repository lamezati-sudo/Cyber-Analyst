"""PostgreSQL connections and the minimum workspace catalog."""

import os

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import UUID


def create_engine() -> sa.Engine:
    url = sa.URL.create(
        "postgresql+psycopg",
        username=os.environ["DB_USER"],
        password=os.environ["DB_PASSWORD"],
        host=os.environ["DB_HOST"],
        port=int(os.getenv("DB_PORT", "5432")),
        database=os.environ["DB_NAME"],
    )
    return sa.create_engine(
        url,
        pool_pre_ping=True,
        pool_timeout=3,
        hide_parameters=True,
        connect_args={"connect_timeout": 3, "options": "-c statement_timeout=5000"},
    )


metadata = sa.MetaData()
organizations = sa.Table(
    "organizations",
    metadata,
    sa.Column("id", UUID, primary_key=True),
    sa.Column("name", sa.String(80), unique=True, nullable=False),
    sa.Column("is_demo", sa.Boolean, nullable=False, server_default=sa.false()),
)
users = sa.Table(
    "users",
    metadata,
    sa.Column("id", UUID, primary_key=True),
    sa.Column("username", sa.String(48), nullable=False, unique=True),
    sa.Column("display_name", sa.String(80), nullable=False),
    sa.Column("password_hash", sa.Text, nullable=False),
    sa.Column("active", sa.Boolean, nullable=False, server_default=sa.true()),
)
memberships = sa.Table(
    "memberships",
    metadata,
    sa.Column("organization_id", sa.ForeignKey("organizations.id"), primary_key=True),
    sa.Column("user_id", sa.ForeignKey("users.id"), primary_key=True),
    sa.Column("role", sa.String(16), nullable=False),
    sa.CheckConstraint("role IN ('reader','analyst','admin')", name="membership_role"),
)
integrations = sa.Table(
    "integrations",
    metadata,
    sa.Column("organization_id", sa.ForeignKey("organizations.id"), primary_key=True),
    sa.Column("id", UUID, primary_key=True),
    sa.Column("name", sa.String(80), nullable=False),
    sa.UniqueConstraint("organization_id", "name"),
)
datasets = sa.Table(
    "datasets",
    metadata,
    sa.Column("organization_id", sa.ForeignKey("organizations.id"), primary_key=True),
    sa.Column("id", UUID, primary_key=True),
    sa.Column("integration_id", UUID, nullable=False),
    sa.Column("case_label", sa.String(80), nullable=False),
    sa.Column("summary", sa.String(160), nullable=False),
    sa.ForeignKeyConstraint(
        ["organization_id", "integration_id"], ["integrations.organization_id", "integrations.id"]
    ),
)
sessions = sa.Table(
    "sessions",
    metadata,
    sa.Column("token_digest", sa.String(64), primary_key=True),
    sa.Column("user_id", sa.ForeignKey("users.id", ondelete="CASCADE"), nullable=False),
    sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False, index=True),
)
