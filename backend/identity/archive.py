"""Authenticated M1 storage for the existing importer container and schema 010."""

import argparse
import sys
from pathlib import Path
from uuid import UUID, uuid4, uuid5

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert

from app.database import create_engine, datasets
from app.importer import INTEGRATION, Actor, authenticate, authorize, scope
from app.storage_v1 import events, normalized, runs
from app.storage_v2 import analyses
from app.storage_v3 import snapshots
from app.storage_v6 import audit

from .handoff import TIMES, history, inputs, render
from .sources import VERSION, Row, canonical, digest, instant, require

ROOT = Path("/identity-lab")


def save(conn: sa.Connection, actor: Actor, dataset: UUID, through: str) -> None:
    catalog, rows = inputs(ROOT, through)
    org = actor.organization
    common = dict(organization_id=org, dataset_id=dataset)
    conn.execute(sa.select(sa.func.pg_advisory_xact_lock(dataset.int >> 65)))
    conn.execute(
        insert(datasets)
        .values(
            organization_id=org,
            id=dataset,
            integration_id=INTEGRATION,
            case_label="Cloud identity",
            summary="Synthetic SAML replay",
        )
        .on_conflict_do_nothing()
    )
    prior = {
        row.id: row.digest
        for row in conn.execute(
            sa.select(events.c.id, events.c.digest).where(scope(events, org, dataset))
        )
    }
    run = uuid4()
    new = [row for row in rows if uuid5(dataset, row.ref) not in prior]
    manifest = canonical(dict(catalog, coverage=[]))
    conn.execute(
        runs.insert().values(
            **common,
            actor=actor.user,
            id=run,
            manifest=manifest,
            manifest_digest=digest(manifest),
            parser_version=VERSION,
            total=len(rows),
            checkpoint=len(rows),
            accepted=len(new),
            duplicate=len(rows) - len(new),
            finished_at=sa.func.clock_timestamp(),
        )
    )
    for line, row in enumerate(rows, 1):
        raw_id = uuid5(dataset, row.ref)
        if raw_id in prior:
            require(prior[raw_id] == digest(row.raw))
            continue
        conn.execute(
            events.insert().values(
                **common,
                id=raw_id,
                run_id=run,
                line=line,
                source=row.source,
                producer="identity-" + row.source,
                source_event_id=row.native,
                content=row.raw,
                digest=digest(row.raw),
            )
        )
        public = {"ref": row.ref, "kind": row.data["kind"]}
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
                action=row.data.get("action", row.data["kind"]),
                category="identity",
                outcome=row.data.get("outcome"),
                correlation_ids={},
                source_fields=public,
            )
        )
    for report in history(rows, catalog["scope"], through):
        at = instant(report["cutoff"])
        analysis = uuid5(dataset, report["cutoff"])
        pages = [p for p in catalog["pages"] if instant(p["received"]) <= at]
        policy = dict(version=VERSION, scope=catalog["scope"], pages=pages)
        fingerprint = digest(canonical(policy))
        old = conn.scalar(
            sa.select(analyses.c.input_digest).where(
                scope(analyses, org, dataset), analyses.c.id == analysis
            )
        )
        if old is not None:
            require(old == fingerprint)
            continue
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
        conn.execute(
            snapshots.insert().values(
                **common,
                analysis_id=analysis,
                report=report,
                states={"markdown": render([report]), "digest": digest(canonical(report))},
            )
        )
    audit(conn, org, actor.user, dataset, "identity_import", run, digest=digest(manifest))


def read(conn: sa.Connection, actor: Actor, dataset: UUID, through: str) -> list[Row]:
    stored = conn.execute(
        sa.select(snapshots.c.report, snapshots.c.states, snapshots.c.analysis_id)
        .select_from(snapshots.join(analyses))
        .where(
            scope(snapshots, actor.organization, dataset),
            analyses.c.rule_version == VERSION,
            analyses.c.cutoff <= instant(through),
        )
        .order_by(analyses.c.cutoff)
    ).all()
    require(len(stored) == TIMES.index(through) + 1)
    result = []
    for row in stored:
        require(digest(canonical(row.report)) == row.states["digest"])
        audit(
            conn,
            actor.organization,
            actor.user,
            dataset,
            "identity_handoff",
            row.analysis_id,
            digest=row.states["digest"],
        )
        result.append(dict(report=row.report, markdown=row.states["markdown"]))
    return result


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("action", choices=["save", "show"])
    parser.add_argument("--through", choices=TIMES, required=True)
    parser.add_argument("--user", required=True)
    args = parser.parse_args()
    try:
        db = create_engine()
        actor = authenticate(db, args.user, sys.stdin.readline().rstrip("\r\n"))
        dataset = uuid5(actor.organization, VERSION)
        with db.begin() as conn:
            authorize(conn, actor)
            if args.action == "save":
                save(conn, actor, dataset, args.through)
            result = read(conn, actor, dataset, args.through)
    except Exception:
        # Do not serialize exception messages, SQL parameters or source fragments.
        parser.exit(
            2, "Identity archive unavailable. Check analyst access, inputs and saved cutoffs.\n"
        )
    sys.stdout.buffer.write(canonical(result) + b"\n")


if __name__ == "__main__":
    main()
