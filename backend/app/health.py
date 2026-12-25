"""Dataset health from delivered observations and the most recent manifest."""

from typing import Any
from uuid import UUID

import sqlalchemy as sa

from app.bundle import Problem, decode, digest, instant
from app.storage_v1 import events, normalized, runs


def summary(conn: sa.Connection, organization: UUID, dataset: UUID) -> dict[str, Any]:
    run = conn.execute(
        sa.select(runs)
        .where(runs.c.organization_id == organization, runs.c.dataset_id == dataset)
        .order_by(runs.c.started_at.desc())
        .limit(1)
    ).first()
    if run is None:
        raise Problem("Check the dataset reference and import history")
    if digest(run.manifest) != run.manifest_digest:
        raise Problem("Stored manifest failed integrity verification")
    intervals = decode(run.manifest)["coverage"]
    if run.finished_at is None:
        state = "incomplete_import"
    elif run.rejected or run.conflicting:
        state = "partial_import" if run.accepted + run.duplicate else "import_failed"
    else:
        state = "complete"

    # Each logical observation contributes once, including after parser updates.
    select = (
        sa.select(
            events.c.source,
            normalized.c.action,
            events.c.ingested_at,
            normalized.c.event_time,
            normalized.c.available_at,
            normalized.c.source_fields["bucket"].astext.label("bucket"),
            normalized.c.source_fields["service"].astext.label("service"),
            normalized.c.source_fields["component"].astext.label("component"),
        )
        .select_from(events.join(normalized))
        .where(events.c.organization_id == organization, events.c.dataset_id == dataset)
        .distinct(events.c.id)
        .order_by(events.c.id, normalized.c.parser_version.desc())
    )
    rows = conn.execute(select).all()
    names = {r.source for r in rows} | {c["source"] for c in intervals}
    report = []
    for name in sorted(names):
        matching = [r for r in rows if r.source == name]
        declarations = [c for c in intervals if c["source"] == name]
        scopes = []
        for c in declarations:
            start, end = instant(c["start"]), instant(c["end"])
            target = c.get("scope", c.get("bucket"))
            window = [
                r
                for r in matching
                if start <= r.event_time < end and (not c.get("action") or c["action"] == r.action)
            ]
            field = {"cloudtrail": "bucket", "inventory": "component"}.get(name, "service")
            count = sum(getattr(r, field) == target for r in window)
            uncertain = any(getattr(r, field) is None for r in window)
            conflict = any(
                d.get("scope", d.get("bucket")) == target
                and d.get("action") == c.get("action")
                and d["status"] != c["status"]
                and instant(d["start"]) < end
                and instant(d["end"]) > start
                for d in declarations
            )
            status = c["status"]
            if conflict or (count and status in ("excluded", "unavailable")):
                status = "conflicting_coverage"
            elif status == "unknown":
                status = "unknown_collection"
            elif status == "covered":
                if state != "complete":
                    status = state
                elif uncertain:
                    status = "unknown_scope"
                elif count == 0:
                    status = "covered_empty"
            scopes.append(
                dict(
                    scope=target,
                    action=c.get("action"),
                    start=c["start"],
                    end=c["end"],
                    declared=c["status"],
                    status=status,
                    observations=count,
                )
            )
        last = max(matching, key=lambda r: r.available_at, default=None)
        report.append(
            dict(
                source=name,
                observations=len(matching),
                intervals=scopes,
                collection="see_intervals" if scopes else "unknown_collection",
                last_ingested_at=max(r.ingested_at for r in matching).isoformat()
                if matching
                else None,
                last_available_at=last.available_at.isoformat() if last else None,
                simulated_lag_seconds=(last.available_at - last.event_time).total_seconds()
                if last
                else None,
            )
        )
    return dict(
        dataset_id=str(dataset),
        run_id=str(run.id),
        status=state,
        checkpoint=run.checkpoint,
        total=run.total,
        accepted=run.accepted,
        rejected=run.rejected,
        duplicate=run.duplicate,
        conflicting=run.conflicting,
        parser_version=run.parser_version,
        sources=report,
    )
