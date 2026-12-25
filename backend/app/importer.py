"""Authenticated local ingestion. Commit each bounded batch and its cursor together."""

import argparse
import base64
import getpass
import json
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Never
from uuid import UUID, uuid4, uuid5

import sqlalchemy as sa
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from sqlalchemy.dialects.postgresql import insert

from app.bundle import MAX_BATCH, Bundle, Problem, digest, instant, load, parse_record
from app.cli import stable_id
from app.database import create_engine, datasets, memberships, users
from app.storage_v1 import coverage, deployments, events, normalized, quarantine, runs

VERSION = "lab-v1.0"
COUNTERS = ("accepted", "rejected", "duplicate", "conflicting")
INTEGRATION = stable_id("import")
DENIED = "Check credentials and analyst or admin workspace membership"


@dataclass(frozen=True)
class Actor:
    user: UUID
    organization: UUID


def authorize(conn: sa.Connection, actor: Actor) -> None:
    match = conn.scalar(
        sa.select(memberships.c.role)
        .select_from(memberships.join(users))
        .where(
            memberships.c.user_id == actor.user,
            memberships.c.organization_id == actor.organization,
            users.c.active,
        )
    )
    if match not in ("analyst", "admin"):
        raise Problem(DENIED)


def authenticate(db: sa.Engine, username: str, password: str) -> Actor:
    with db.connect() as conn:
        rows = conn.execute(
            sa.select(users.c.id, users.c.password_hash, memberships.c.organization_id)
            .select_from(users.join(memberships))
            .where(users.c.username == username, users.c.active)
        ).all()
        if len(rows) != 1:
            raise Problem(DENIED)
        row = rows[0]
        try:
            PasswordHasher().verify(row.password_hash, password)
        except VerificationError:
            raise Problem(DENIED) from None
        actor = Actor(row.id, row.organization_id)
        authorize(conn, actor)
        return actor


def scope(table: sa.Table, org: UUID, dataset: UUID) -> sa.ColumnElement[bool]:
    return sa.and_(table.c.organization_id == org, table.c.dataset_id == dataset)


def project(conn: sa.Connection, org: UUID, dataset: UUID, ref: UUID, row: dict[str, Any]) -> None:
    data = row["data"]
    source = row["source"]
    ids = {
        k: data[k]
        for k in ("edge_id", "interaction_id", "sdk_request_id", "request_id")
        if k in data
    }
    identity = dict(organization_id=org, dataset_id=dataset, raw_id=ref, parser_version=VERSION)
    conn.execute(
        normalized.insert().values(
            **identity,
            normalization_version="1",
            event_time=instant(row["event_time"]),
            available_at=instant(row["available_at"]),
            original_time=row["event_time"],
            original_availability=row["available_at"],
            category={"cloudtrail": "cloud", "waf": "web"}.get(source, source),
            action=data.get("action", data.get("rule_action", source)),
            outcome=data.get("outcome", data.get("decision")),
            resource_id=data["bucket"] + "/" + data["key"]
            if "bucket" in data
            else data.get("route"),
            correlation_ids=ids,
            source_fields=data,
        )
    )
    if source == "deployment":
        conn.execute(
            deployments.insert().values(
                **identity,
                service=data["service"],
                environment=data["environment"],
                build=data["build"],
                digest=data["digest"],
                valid_from=instant(data["valid_from"]),
                valid_to=instant(data["valid_to"]) if data["valid_to"] else None,
            )
        )


def store_record(
    conn: sa.Connection,
    org: UUID,
    dataset: UUID,
    run: UUID,
    line: int,
    raw: bytes,
    issues: list[dict[str, Any]],
) -> str:
    checksum = digest(raw)
    common = dict(
        organization_id=org, dataset_id=dataset, run_id=run, line=line, content=raw, digest=checksum
    )
    original = None
    try:
        row = parse_record(raw)
    except Problem as exc:
        reason = str(exc)
    else:
        prior = conn.execute(
            sa.select(events.c.id, events.c.digest).where(
                scope(events, org, dataset),
                events.c.producer == row["producer"],
                events.c.source_event_id == row["id"],
            )
        ).first()
        if prior is None:
            ref = uuid4()
            conn.execute(
                events.insert().values(
                    **common,
                    id=ref,
                    source=row["source"],
                    producer=row["producer"],
                    source_event_id=row["id"],
                )
            )
            project(conn, org, dataset, ref, row)
            return "accepted"
        if prior.digest == checksum:
            if (
                conn.scalar(
                    sa.select(normalized.c.raw_id).where(
                        scope(normalized, org, dataset),
                        normalized.c.raw_id == prior.id,
                        normalized.c.parser_version == VERSION,
                    )
                )
                is None
            ):
                project(conn, org, dataset, prior.id, row)
            return "duplicate"
        original = prior.id
        reason = "Compare changed bytes with the original source ID"
    issue = uuid5(dataset, checksum + reason)
    conn.execute(
        insert(quarantine)
        .values(**common, id=issue, reason=reason, original_id=original)
        .on_conflict_do_nothing()
    )
    issues.append({"line": line, "reason": reason, "reference": str(issue)})
    return "conflicting" if original else "rejected"


def begin(conn: sa.Connection, actor: Actor, bundle: Bundle, dataset: UUID) -> UUID:
    org = actor.organization
    authorize(conn, actor)
    # Serialize creation of the open run for this organization and dataset.
    conn.execute(sa.select(sa.func.pg_advisory_xact_lock(uuid5(org, str(dataset)).int >> 65)))
    conn.execute(
        insert(datasets)
        .values(
            organization_id=org,
            id=dataset,
            integration_id=INTEGRATION,
            case_label="Bundle " + bundle.key,
            summary="Synthetic evidence import",
        )
        .on_conflict_do_nothing()
    )
    if (
        conn.scalar(
            sa.select(datasets.c.integration_id).where(
                datasets.c.organization_id == org, datasets.c.id == dataset
            )
        )
        != INTEGRATION
    ):
        raise Problem("Choose a dataset assigned to the synthetic integration")
    previous = conn.execute(
        sa.select(runs).where(scope(runs, org, dataset), runs.c.finished_at.is_(None))
    ).first()
    fingerprint = digest(bundle.manifest)
    if previous:
        if (
            previous.manifest_digest != fingerprint
            or previous.parser_version != VERSION
            or previous.actor != actor.user
        ):
            raise Problem(
                "Resume the unfinished import with the original account, manifest, stream and parser"
            )
        return UUID(str(previous.id))
    run = uuid4()
    conn.execute(
        runs.insert().values(
            organization_id=org,
            dataset_id=dataset,
            id=run,
            actor=actor.user,
            manifest=bundle.manifest,
            manifest_digest=fingerprint,
            parser_version=VERSION,
            total=len(bundle.lines),
        )
    )
    return run


def ingest(db: sa.Engine, actor: Actor, bundle: Bundle, batch_size: int = 50) -> dict[str, Any]:
    if not 1 <= batch_size <= MAX_BATCH:
        raise Problem("Select a batch size from 1 to 100")
    dataset = uuid5(INTEGRATION, bundle.key)
    org = actor.organization
    with db.begin() as conn:
        run = begin(conn, actor, bundle, dataset)
    where = sa.and_(scope(runs, org, dataset), runs.c.id == run)
    while True:
        with db.begin() as conn:
            current = conn.execute(sa.select(runs).where(where).with_for_update()).mappings().one()
            authorize(conn, actor)
            counts = {k: current[k] for k in COUNTERS}
            issues = list(current["issues"])
            end = min(current["checkpoint"] + batch_size, len(bundle.lines))
            for index in range(current["checkpoint"], end):
                result = store_record(
                    conn, org, dataset, run, index + 1, bundle.lines[index], issues
                )
                counts[result] += 1
            done = end == len(bundle.lines)
            if done and current["finished_at"] is None:
                for item in bundle.coverage:
                    conn.execute(
                        insert(coverage)
                        .values(
                            organization_id=org,
                            dataset_id=dataset,
                            run_id=run,
                            source=item["source"],
                            bucket=item["bucket"],
                            start_at=instant(item["start"]),
                            end_at=instant(item["end"]),
                            status=item["status"],
                        )
                        .on_conflict_do_nothing()
                    )
            if current["finished_at"] is None:
                conn.execute(
                    runs.update()
                    .where(where)
                    .values(
                        **counts,
                        issues=issues,
                        checkpoint=end,
                        finished_at=sa.func.clock_timestamp() if done else None,
                    )
                )
            if done:
                ref = conn.scalar(
                    sa.select(events.c.id)
                    .where(scope(events, org, dataset))
                    .order_by(events.c.id)
                    .limit(1)
                )
                return dict(
                    run_id=str(run),
                    dataset_id=str(dataset),
                    checkpoint=end,
                    **counts,
                    issues=issues,
                    example_reference=str(ref) if ref else None,
                )


def references(
    db: sa.Engine, actor: Actor, dataset: UUID, after: UUID | None = None
) -> dict[str, Any]:
    """List opaque accepted-record references without reading source payloads."""
    with db.connect() as conn:
        authorize(conn, actor)
        query = sa.select(events.c.id, events.c.source, events.c.run_id, events.c.line).where(
            scope(events, actor.organization, dataset)
        )
        if after is not None:
            query = query.where(events.c.id > after)
        rows = conn.execute(query.order_by(events.c.id).limit(101)).all()
        return {
            "records": [
                dict(reference=str(r.id), source=r.source, run_id=str(r.run_id), line=r.line)
                for r in rows[:100]
            ],
            "next_after": str(rows[99].id) if len(rows) > 100 else None,
        }


def inspect(
    db: sa.Engine, actor: Actor, dataset: UUID, ref: UUID, include_bytes: bool = False
) -> dict[str, Any]:
    with db.connect() as conn:
        authorize(conn, actor)
        for table in (events, quarantine):
            record = (
                conn.execute(
                    sa.select(table).where(
                        scope(table, actor.organization, dataset), table.c.id == ref
                    )
                )
                .mappings()
                .first()
            )
            if record:
                if digest(record["content"]) != record["digest"]:
                    raise Problem("Stored bytes failed integrity verification")
                result: dict[str, Any] = dict(
                    reference=str(ref),
                    dataset_id=str(dataset),
                    run_id=str(record["run_id"]),
                    line=record["line"],
                    sha256=record["digest"],
                    ingested_at=record["ingested_at"].isoformat(),
                    kind=table.name,
                )
                if record.get("original_id"):
                    result["original_reference"] = str(record["original_id"])
                if table is events:
                    result["source"] = record["source"]
                    result["projections"] = [
                        dict(
                            parser_version=r.parser_version,
                            normalization_version=r.normalization_version,
                            event_time=r.event_time.isoformat(),
                            available_at=r.available_at.isoformat(),
                        )
                        for r in conn.execute(
                            sa.select(
                                normalized.c.parser_version,
                                normalized.c.normalization_version,
                                normalized.c.event_time,
                                normalized.c.available_at,
                            )
                            .where(
                                scope(normalized, actor.organization, dataset),
                                normalized.c.raw_id == ref,
                            )
                            .order_by(normalized.c.parser_version)
                        )
                    ]
                if include_bytes:
                    result["content_base64"] = base64.b64encode(record["content"]).decode("ascii")
                return result
    raise Problem("Check the dataset and evidence reference")


class Parser(argparse.ArgumentParser):
    def error(self, message: str) -> Never:
        raise Problem("Check command arguments with --help")


def main() -> int:
    parser = Parser(description="Local synthetic evidence. Enter your lab password when prompted.")
    parser.add_argument("--user", required=True)
    commands = parser.add_subparsers(required=True, dest="command")
    ingest_cmd = commands.add_parser("import")
    ingest_cmd.add_argument("bundle")
    ingest_cmd.add_argument("--batch-size", type=int, default=50)
    catalog = commands.add_parser("list")
    catalog.add_argument("dataset", type=UUID)
    catalog.add_argument("--after", type=UUID)
    inspect_cmd = commands.add_parser("inspect")
    inspect_cmd.add_argument("dataset", type=UUID)
    inspect_cmd.add_argument("reference", type=UUID)
    inspect_cmd.add_argument(
        "--raw", action="store_true", help="Include protected original bytes as base64"
    )
    try:
        args = parser.parse_args()
        password = (
            getpass.getpass("Lab password: ")
            if sys.stdin.isatty()
            else sys.stdin.readline(256).rstrip("\r\n")
        )
        db = create_engine()
        actor = authenticate(db, args.user, password)
        if args.command == "import":
            result = ingest(db, actor, load(Path("/bundles"), args.bundle), args.batch_size)
        elif args.command == "list":
            result = references(db, actor, args.dataset, args.after)
        else:
            result = inspect(db, actor, args.dataset, args.reference, args.raw)
        print(json.dumps(result))
        return 1 if result.get("issues") else 0
    except Problem as exc:
        print(json.dumps({"error": str(exc)}), file=sys.stderr)
        return 2
    except (sa.exc.SQLAlchemyError, OSError, EOFError, KeyboardInterrupt):
        print(
            '{"error":"Check services and retry with the same inputs to resume"}', file=sys.stderr
        )
        return 2


if __name__ == "__main__":
    sys.exit(main())
