"""Authenticated imports. Commit each file cursor and all rows it covers together."""

import argparse
import sys
from dataclasses import asdict
from datetime import datetime
from pathlib import Path
from uuid import UUID, uuid4, uuid5

import sqlalchemy as sa
from backend.identity.handoff import TIMES
from backend.identity.sources import Row, canonical, decode, digest, instant, require
from sqlalchemy.dialects.postgresql import insert

from app.database import create_engine, datasets
from app.importer import INTEGRATION, Actor, authenticate, authorize, scope
from app.storage_v1 import events, normalized, runs
from app.storage_v2 import analyses
from app.storage_v3 import snapshots
from app.storage_v6 import audit

from .handoff import render
from .replay import combine
from .sources import (
    MAX_BYTES,
    MAX_LINES,
    VERSION,
    Cursor,
    Event,
    catalog,
    distinct,
    read_batch,
    stream_id,
)

ROOT = Path("/endpoint-lab")


def checkpoint(conn: sa.Connection, actor: Actor, dataset: UUID) -> Row:
    latest = conn.execute(
        sa.select(runs.c.manifest, runs.c.manifest_digest)
        .where(scope(runs, actor.organization, dataset), runs.c.parser_version == VERSION)
        .order_by(runs.c.finished_at.desc(), runs.c.started_at.desc())
        .limit(1)
    ).first()
    if not latest:
        return {}
    require(digest(latest.manifest) == latest.manifest_digest)
    return dict(decode(latest.manifest)["progress"])


def store_batch(conn: sa.Connection, actor: Actor, dataset: UUID, meta: Row) -> Row | None:
    authorize(conn, actor)
    org = actor.organization
    common = dict(organization_id=org, dataset_id=dataset)
    conn.execute(sa.select(sa.func.pg_advisory_xact_lock(dataset.int >> 65)))
    conn.execute(
        insert(datasets)
        .values(
            organization_id=org,
            id=dataset,
            integration_id=INTEGRATION,
            case_label="Endpoint and network",
            summary="Synthetic endpoint evidence",
        )
        .on_conflict_do_nothing()
    )
    progress = checkpoint(conn, actor, dataset)
    key = stream_id(meta)
    saved = progress.get(key)
    prior = Cursor(**saved["cursor"]) if saved else Cursor()
    context = {k: v for k, v in meta.items() if k not in ("file", "sha256", "received")}
    if saved:
        require(
            saved["context"] == context and instant(saved["received"]) <= instant(meta["received"])
        )
    batch = read_batch(ROOT / "fixtures/endpoint", meta, prior, limit=2)
    if not batch.rows:
        require(batch.complete)
        return None
    progress[key] = dict(cursor=asdict(batch.cursor), context=context, received=meta["received"])
    require(sum(p["cursor"]["lines"] for p in progress.values()) <= MAX_LINES)
    require(sum(p["cursor"]["offset"] for p in progress.values()) <= MAX_BYTES)
    manifest = canonical(dict(page=meta, progress=progress, coverage=[]))
    run = uuid4()
    existing = {
        r.source_event_id: (r.digest, r.source_fields, r.available_at)
        for r in conn.execute(
            sa.select(
                events.c.source_event_id,
                events.c.digest,
                normalized.c.source_fields,
                normalized.c.available_at,
            )
            .select_from(events.join(normalized))
            .where(
                scope(events, org, dataset),
                events.c.source_event_id.in_([e.ref for e in batch.rows]),
            )
        )
    }
    distinct(batch.rows)
    added = []
    for i, row in enumerate(batch.rows, prior.lines + 1):
        if row.ref in existing:
            stored, fields, received = existing[row.ref]
            require(stored == digest(row.raw) and fields == row.data and received <= row.received)
        else:
            existing[row.ref] = (digest(row.raw), row.data, row.received)
            added.append((i, row))
    count = len(batch.rows)
    conn.execute(
        runs.insert().values(
            **common,
            actor=actor.user,
            id=run,
            manifest=manifest,
            manifest_digest=digest(manifest),
            parser_version=VERSION,
            total=count,
            checkpoint=count,
            accepted=len(added),
            duplicate=count - len(added),
            finished_at=sa.func.clock_timestamp(),
        )
    )
    for line, row in added:
        raw_id = uuid5(dataset, row.ref)
        conn.execute(
            events.insert().values(
                **common,
                id=raw_id,
                run_id=run,
                line=line,
                source=row.feed,
                producer=row.source,
                source_event_id=row.ref,
                content=row.raw,
                digest=digest(row.raw),
            )
        )
        conn.execute(
            normalized.insert().values(
                **common,
                raw_id=raw_id,
                parser_version=VERSION,
                normalization_version="1",
                event_time=row.at,
                available_at=row.received,
                original_time=row.at.isoformat(),
                original_availability=row.received.isoformat(),
                action=row.data["kind"],
                category="endpoint" if row.feed == "sysmon" else "network",
                correlation_ids={},
                source_fields=row.data,
            )
        )
    audit(conn, org, actor.user, dataset, "endpoint_batch", run, digest=digest(manifest))
    return dict(added=len(added), duplicates=count - len(added), complete=batch.complete)


def observations(conn: sa.Connection, org: UUID, dataset: UUID, at: datetime) -> list[Event]:
    rows = conn.execute(
        sa.select(
            events.c.source_event_id,
            events.c.source,
            events.c.producer,
            normalized.c.event_time,
            normalized.c.available_at,
            normalized.c.source_fields,
            events.c.content,
            events.c.digest,
        )
        .select_from(events.join(normalized))
        .where(
            scope(events, org, dataset),
            normalized.c.parser_version == VERSION,
            normalized.c.available_at <= at,
        )
    )
    results = []
    for row in rows:
        require(digest(row.content) == row.digest)
        results.append(
            Event(
                row.source_event_id,
                row.source,
                row.producer,
                row.event_time,
                row.available_at,
                row.source_fields,
                row.content,
            )
        )
    return distinct(results)


def snapshot(conn: sa.Connection, actor: Actor, dataset: UUID, through: str, save: bool) -> Row:
    authorize(conn, actor)
    org = actor.organization
    analysis = uuid5(dataset, through)
    conn.execute(sa.select(sa.func.pg_advisory_xact_lock(dataset.int >> 65)))
    previous = conn.execute(
        sa.select(snapshots.c.report, snapshots.c.states).where(
            scope(snapshots, org, dataset), snapshots.c.analysis_id == analysis
        )
    ).first()
    if save:
        at = instant(through)
        rows = observations(conn, org, dataset, at)
        result = combine(ROOT, rows, through)
        if previous:
            require(previous.report == result)
        else:
            policy = dict(
                version=VERSION,
                streams=checkpoint(conn, actor, dataset),
                cloud_version=result["cloud"]["version"],
                skew_limit_ms=result["local"]["skew_limit_ms"],
            )
            fingerprint = digest(
                canonical([policy, [(r.ref, digest(r.raw)) for r in rows], result["cloud"]])
            )
            common = dict(organization_id=org, dataset_id=dataset)
            conn.execute(
                analyses.insert().values(
                    **common,
                    id=analysis,
                    cutoff=at,
                    rule_version=VERSION,
                    policy=policy,
                    input_digest=fingerprint,
                )
            )
            body = dict(report=result, markdown=render(result))
            conn.execute(
                snapshots.insert().values(
                    **common,
                    analysis_id=analysis,
                    report=result,
                    states=dict(markdown=body["markdown"], digest=digest(canonical(body))),
                )
            )
            audit(conn, org, actor.user, dataset, "endpoint_save", analysis, digest=fingerprint)
            return body
    if not previous:
        raise ValueError("No archived cutoff")
    body = dict(report=previous.report, markdown=previous.states["markdown"])
    require(digest(canonical(body)) == previous.states["digest"])
    audit(
        conn, org, actor.user, dataset, "endpoint_show", analysis, digest=previous.states["digest"]
    )
    return body


def execute(db: sa.Engine, actor: Actor, action: str, through: str, stop: int | None) -> Row:
    dataset = uuid5(actor.organization, VERSION)
    receipts = []
    if action == "save":
        for meta in catalog(ROOT)["files"]:
            if instant(meta["received"]) > instant(through):
                continue
            while True:
                with db.begin() as conn:
                    receipt = store_batch(conn, actor, dataset, meta)
                if not receipt:
                    break
                receipts.append(receipt)
                if len(receipts) == stop:
                    return dict(batches=receipts, paused=True)
                if receipt["complete"]:
                    break
    with db.begin() as conn:
        return dict(
            batches=receipts,
            paused=False,
            **snapshot(conn, actor, dataset, through, action == "save"),
        )


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["save", "show"])
    parser.add_argument("--user", required=True)
    parser.add_argument("--through", choices=TIMES, required=True)
    parser.add_argument("--pause", type=int)
    args = parser.parse_args()
    try:
        db = create_engine()
        actor = authenticate(db, args.user, sys.stdin.readline().rstrip("\r\n"))
        result = execute(db, actor, args.action, args.through, args.pause)
    except Exception:
        parser.exit(
            2, "Endpoint archive unavailable. Check analyst access, source integrity and cutoff.\n"
        )
    sys.stdout.buffer.write(canonical(result) + b"\n")


if __name__ == "__main__":
    main()
