"""Enroll a second local analyst explicitly using the bootstrap container."""

import os
import sys

import sqlalchemy as sa
from argon2 import PasswordHasher

from app.cli import stable_id
from app.database import create_engine, memberships, organizations, users


def main() -> None:
    password = sys.stdin.readline().rstrip("\r\n")
    if not 24 <= len(password) <= 128 or password in {
        v for k, v in os.environ.items() if k.endswith("_PASSWORD")
    }:
        raise SystemExit("Use a distinct 24 to 128 character lab password.")
    org = stable_id("NovaBank Lab")
    user = stable_id("relief")
    with create_engine().begin() as conn:
        if not conn.scalar(sa.select(organizations.c.is_demo).where(organizations.c.id == org)):
            raise SystemExit("Demo workspace required.")
        if conn.scalar(sa.select(users.c.id).where(users.c.username == "relief")):
            raise SystemExit("Relief analyst already exists. No password changed.")
        conn.execute(
            users.insert().values(
                id=user,
                username="relief",
                display_name="Sam Rivera",
                password_hash=PasswordHasher().hash(password),
            )
        )
        conn.execute(memberships.insert().values(organization_id=org, user_id=user, role="analyst"))
    print("Relief analyst enrolled.")


if __name__ == "__main__":
    main()
