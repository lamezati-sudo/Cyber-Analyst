"""Isolated replay driver. Reads only bundle IDs, workspace options and UTC cutoffs."""

import json
import os
import secrets
import sys
from pathlib import Path
from typing import Any
from uuid import UUID

import sqlalchemy as sa
from alembic import command
from alembic.config import Config

from app.bundle import Problem, load
from app.cases import investigate
from app.cli import seed
from app.database import create_engine, memberships, organizations
from app.importer import Actor, authenticate, ingest
from app.queue import queue
from app.revisions import review


def exercise(db: sa.Engine, actor: Actor, other: Actor, task: dict[str, Any]) -> dict[str, Any]:
    bundle = load(Path("/examples" if task["extended"] else "/bundles"), task["bundle"])
    receipt = ingest(db, actor, bundle)
    dataset = UUID(receipt["dataset_id"])
    reports = [investigate(db, actor, dataset, t)[0] for t in task["cutoffs"]]
    before = queue(db, actor, dataset)
    repeated = ingest(db, actor, bundle, 1)
    again = [investigate(db, actor, dataset, t)[0] for t in task["cutoffs"]]
    result = dict(
        reports=reports,
        before=before,
        after=queue(db, actor, dataset),
        same=again == reports,
        duplicate=repeated["duplicate"],
        count=len(bundle.lines),
        issues=bool(receipt["issues"] or repeated["issues"]),
    )
    if task["overlap"]:
        second = UUID(ingest(db, other, bundle)["dataset_id"])
        last = investigate(db, other, second, task["cutoffs"][-1])[0]
        denied = False
        try:
            review(db, other, second, UUID(reports[-1]["analysis_id"]), "replay")
        except Problem:
            denied = True
        result.update(other=last, other_queue=queue(db, other, second), denied=denied)
    return result


def main() -> None:
    if os.getenv("DB_NAME") != "lab_test" or os.getenv("DB_HOST") != "test-db":
        raise RuntimeError("Use the isolated Compose test service")
    command.upgrade(Config("alembic.ini"), "head")
    db = create_engine()
    passwords = {name: secrets.token_urlsafe(32) for name in ("north", "south")}
    with db.begin() as conn:
        if conn.scalar(sa.text("SELECT current_database()")) != "lab_test" or conn.scalar(
            sa.select(sa.func.count()).select_from(organizations)
        ):
            raise RuntimeError("Expected an empty temporary database")
        seed(conn, passwords)
        conn.execute(
            memberships.update().where(memberships.c.role == "reader").values(role="analyst")
        )
    north, south = (authenticate(db, k, v) for k, v in passwords.items())
    results = []
    for task in json.load(sys.stdin):
        try:
            results.append(exercise(db, north, south, task))
        except (Problem, sa.exc.SQLAlchemyError, ValueError) as exc:
            results.append({"error": type(exc).__name__})
    print(json.dumps(results))


if __name__ == "__main__":
    main()
