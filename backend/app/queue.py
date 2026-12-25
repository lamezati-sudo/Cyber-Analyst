"""Scoped queue transitions. Historical views and rule experiments never notify."""

import json
from datetime import datetime
from typing import Any
from uuid import UUID, uuid4, uuid5

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert

from app.bundle import Problem, digest
from app.catalog_v1 import RULES, VERSION
from app.database import organizations
from app.importer import Actor, authorize, scope
from app.storage_v4 import audit, cases, catalog, items, updates
from app.storage_v5 import published

Doc = dict[str, Any]


def log(
    conn: sa.Connection,
    actor: Actor,
    dataset: UUID,
    analysis: UUID,
    action: str,
    content: Doc,
    record: UUID | None = None,
) -> UUID:
    event = uuid4()
    conn.execute(
        audit.insert().values(
            organization_id=actor.organization,
            dataset_id=dataset,
            analysis_id=analysis,
            id=event,
            actor=actor.user,
            action=action,
            record_id=record,
            format="handoff-json-v1" if action == "handoff" else None,
            content_digest=digest(json.dumps(content, sort_keys=True).encode()),
        )
    )
    return event


def latest(conn: sa.Connection, actor: Actor, dataset: UUID) -> dict[UUID, sa.Row[Any]]:
    query = (
        sa.select(updates)
        .where(scope(updates, actor.organization, dataset))
        .distinct(updates.c.case_id)
        .order_by(updates.c.case_id, updates.c.sequence.desc())
    )
    return {r.case_id: r for r in conn.execute(query)}


def publish(
    conn: sa.Connection,
    actor: Actor,
    dataset: UUID,
    analysis: UUID,
    cutoff: datetime,
    report: Doc,
    raw: dict[str, UUID],
) -> None:
    current = latest(conn, actor, dataset)
    base = dict(organization_id=actor.organization, dataset_id=dataset)
    conn.execute(insert(published).values(**base, analysis_id=analysis).on_conflict_do_nothing())
    for state in report["work"]:
        rule, subject = state["rule"], state["subject"]
        identity = uuid5(actor.organization, json.dumps([str(dataset), rule, subject]))
        old = current.get(identity)
        if old and (old.cutoff > cutoff or old.state == state):
            continue
        if (
            conn.scalar(
                sa.select(updates.c.sequence).where(
                    scope(updates, actor.organization, dataset),
                    updates.c.case_id == identity,
                    updates.c.analysis_id == analysis,
                )
            )
            is not None
        ):
            continue
        conn.execute(
            insert(cases)
            .values(**base, id=identity, rule=rule, subject=subject)
            .on_conflict_do_nothing()
        )
        event = log(conn, actor, dataset, analysis, "queue_update", state)
        entry = dict(**base, analysis_id=analysis, case_id=identity)
        conn.execute(
            updates.insert().values(
                **entry,
                rule=rule,
                version=VERSION,
                cutoff=cutoff,
                state=state,
                sequence=old.sequence + 1 if old else 1,
                audit_id=event,
            )
        )
        conn.execute(items.insert(), [dict(**entry, raw_id=raw[ref]) for ref in state["evidence"]])


def queue(db: sa.Engine, actor: Actor, dataset: UUID) -> Doc:
    with db.connect() as conn:
        authorize(conn, actor)
        rows = latest(conn, actor, dataset)
        return dict(
            dataset_id=str(dataset),
            updates=sum(r.sequence for r in rows.values()),
            cases=[
                dict(
                    case_id=str(r.case_id),
                    analysis_id=str(r.analysis_id),
                    sequence=r.sequence,
                    version=r.version,
                    as_of=r.cutoff.isoformat(),
                    **r.state,
                )
                for r in rows.values()
            ],
        )


def rules(conn: sa.Connection, actor: Actor) -> Doc:
    authorize(conn, actor)
    definitions = {
        r.rule: r.definition
        for r in conn.execute(sa.select(catalog).where(catalog.c.version == VERSION))
    }
    if definitions != RULES:
        raise Problem("Check the installed triage catalog version")
    workspace = conn.scalar(
        sa.select(organizations.c.name).where(organizations.c.id == actor.organization)
    )
    settings = definitions["source_alert"]["configuration"]
    settings["approvals"] = [
        grant for grant in settings["approvals"] if grant["organization"] == workspace
    ]
    return dict(version=VERSION, rules=definitions)
