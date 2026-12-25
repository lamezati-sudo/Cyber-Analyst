"""Invalidate saved sessions when an administrator disables a lab account."""

from alembic import op

revision = "010"
down_revision = "009"


def upgrade() -> None:
    op.execute("""
        DELETE FROM sessions USING users WHERE sessions.user_id=users.id AND NOT users.active;
        CREATE FUNCTION revoke_disabled_sessions() RETURNS trigger LANGUAGE plpgsql AS $$
        BEGIN
            DELETE FROM public.sessions WHERE user_id=NEW.id;
            RETURN NEW;
        END $$;
        CREATE TRIGGER revoke_disabled_sessions AFTER UPDATE OF active ON users
          FOR EACH ROW WHEN (OLD.active AND NOT NEW.active)
          EXECUTE FUNCTION revoke_disabled_sessions();
    """)
    # Synchronize issuance with a concurrent disable without granting the API
    # permission to update user records. The function takes no SQL arguments.
    op.execute("""
        CREATE FUNCTION active_session_owner() RETURNS trigger LANGUAGE plpgsql
          SECURITY DEFINER SET search_path = pg_catalog AS $$
        BEGIN
            PERFORM 1 FROM public.users WHERE id=NEW.user_id AND active FOR SHARE;
            IF NOT FOUND THEN RETURN NULL; END IF;
            RETURN NEW;
        END $$;
        REVOKE ALL ON FUNCTION active_session_owner() FROM PUBLIC;
        CREATE TRIGGER active_session_owner BEFORE INSERT ON sessions
          FOR EACH ROW EXECUTE FUNCTION active_session_owner();
    """)


def downgrade() -> None:
    op.execute("""
        DROP TRIGGER active_session_owner ON sessions;
        DROP FUNCTION active_session_owner();
        DROP TRIGGER revoke_disabled_sessions ON users;
        DROP FUNCTION revoke_disabled_sessions();
    """)
