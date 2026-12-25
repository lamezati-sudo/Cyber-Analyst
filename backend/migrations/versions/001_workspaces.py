"""Workspace ownership, account membership and revocable sessions."""

from alembic import op

revision = "001"
down_revision = None


def upgrade() -> None:
    op.execute("""
      CREATE TABLE organizations (
        id uuid PRIMARY KEY, name varchar(80) UNIQUE NOT NULL,
        is_demo boolean DEFAULT false NOT NULL
      );
      CREATE TABLE users (
        id uuid PRIMARY KEY, username varchar(48) UNIQUE NOT NULL,
        display_name varchar(80) NOT NULL, password_hash text NOT NULL,
        active boolean DEFAULT true NOT NULL
      );
      CREATE TABLE memberships (
        organization_id uuid REFERENCES organizations NOT NULL,
        user_id uuid REFERENCES users NOT NULL,
        role varchar(16) NOT NULL CONSTRAINT membership_role
          CHECK (role IN ('reader','analyst','admin')),
        PRIMARY KEY (organization_id, user_id)
      );
      CREATE TABLE integrations (
        organization_id uuid REFERENCES organizations NOT NULL,
        id uuid NOT NULL, name varchar(80) NOT NULL,
        PRIMARY KEY (organization_id, id), UNIQUE (organization_id, name)
      );
      CREATE TABLE datasets (
        organization_id uuid REFERENCES organizations NOT NULL,
        id uuid NOT NULL, integration_id uuid NOT NULL,
        case_label varchar(80) NOT NULL, summary varchar(160) NOT NULL,
        PRIMARY KEY (organization_id, id),
        FOREIGN KEY (organization_id, integration_id)
          REFERENCES integrations (organization_id, id)
      );
      CREATE TABLE sessions (
        token_digest varchar(64) PRIMARY KEY,
        user_id uuid NOT NULL REFERENCES users ON DELETE CASCADE,
        expires_at timestamptz NOT NULL
      );
      CREATE INDEX ix_sessions_expires_at ON sessions (expires_at);
    """)


def downgrade() -> None:
    for table in ("sessions", "datasets", "integrations", "memberships", "users", "organizations"):
        op.drop_table(table)
