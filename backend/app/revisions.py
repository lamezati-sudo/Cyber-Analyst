"""Record evidence-time transitions. Replay never runs today's correlation rules."""

import json
from typing import Any
from uuid import UUID, uuid4, uuid5

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import insert

from app.bundle import Problem, digest
from app.catalog_v1 import RULES
from app.importer import Actor, authorize, scope
from app.queue import log
from app.storage_v2 import analyses
from app.storage_v3 import annotations, claims, evidence, findings, revisions, snapshots

Document = dict[str, Any]
States = dict[str, Document]


def materialize(dataset: UUID, report: Document, previous: States) -> States:
    """Use a separate subject for each observation or linked cloud operation."""
    result: States = {}
    paths = report["paths"]

    def add(
        kind: str, subject: str, refs: list[str], conflicts: list[str], status: str, reason: str
    ) -> None:
        key = str(uuid5(dataset, json.dumps([kind, subject])))
        result[key] = dict(
            kind=kind,
            subject=subject,
            status=status,
            active=True,
            reason=reason,
            evidence=sorted(refs),
            conflicts=sorted(conflicts),
        )

    for kind, refs in report["claims"].items():
        if kind in paths or kind == "escalate_linked_read":
            continue
        if kind == "unmatched_cloud_operation":
            add(kind, "route", refs, [], "unresolved", "request_id_mismatch")
        else:
            for ref in refs:
                unresolved = kind in (
                    "link_unresolved",
                    "object_scope_unknown",
                    "network_gap_visible",
                    "coverage_gaps_visible",
                )
                add(
                    kind,
                    ref,
                    [ref],
                    [],
                    "unresolved" if unresolved else "supported",
                    (report["reason"] if kind == "link_unresolved" else "unverified_coverage")
                    if unresolved
                    else "observed",
                )
    mappings = paths.get("conflict_visible", {})
    for kind, subjects in paths.items():
        for subject, refs in subjects.items():
            if kind == "conflict_visible":
                add(kind, subject, [subject], refs, "conflicted", "conflicting_mapping")
            else:
                add(kind, subject, refs, [], "supported", "matched_identifiers")

    for key, prior in previous.items():
        old = prior["state"]
        if key in result:
            continue
        if not old["active"]:
            result[key] = old
            continue
        if old["status"] != "supported":
            result[key] = {
                **old,
                "active": False,
                "reason": "no_longer_pending",
                "conflicts": [],
            }
            continue
        conflicts = {candidate for ref in old["evidence"] for candidate in mappings.get(ref, [])}
        reason = "conflicting_mapping" if conflicts else "support_removed"
        result[key] = {
            **old,
            "status": "withdrawn",
            "active": False,
            "reason": reason,
            "conflicts": sorted(conflicts),
        }
    for state in result.values():
        if state["status"] == "withdrawn" and state["kind"] == "web_read_linked":
            for flag in ("web_link_withdrawn", "previous_link_preserved_in_history"):
                report["claims"].setdefault(flag, []).append(state["subject"])
    return result


def save(
    conn: sa.Connection,
    actor: Actor,
    dataset: UUID,
    analysis: UUID,
    report: Document,
    previous: States,
    raw: dict[str, UUID],
) -> States:
    base = dict(organization_id=actor.organization, dataset_id=dataset)
    snapshot = dict(**base, analysis_id=analysis)
    current = materialize(dataset, report, previous)
    states: States = {}
    changes = []
    citations = []
    # investigate() holds the dataset transaction lock. Fetch previous sequences
    # in bulk, retaining the parent-specific reuse semantics across rule branches.
    pending = {
        UUID(k): digest(
            json.dumps([previous.get(k, {}).get("sequence"), v], sort_keys=True).encode()
        )
        for k, v in current.items()
        if previous.get(k, {}).get("state") != v
    }
    maxima: dict[UUID, int] = {}
    reused: dict[UUID, int] = {}
    if pending:
        scoped = scope(revisions, actor.organization, dataset)
        maxima = dict(
            conn.execute(
                sa.select(revisions.c.claim_id, sa.func.max(revisions.c.sequence))
                .where(scoped, revisions.c.claim_id.in_(pending.keys()))
                .group_by(revisions.c.claim_id)
            )
            .tuples()
            .all()
        )
        if maxima:
            reused = dict(
                conn.execute(
                    sa.select(revisions.c.claim_id, revisions.c.sequence).where(
                        scoped,
                        sa.tuple_(revisions.c.claim_id, revisions.c.transition).in_(
                            [(k, pending[k]) for k in maxima]
                        ),
                    )
                )
                .tuples()
                .all()
            )
    new_claims = []
    for key, state in sorted(current.items()):
        prior = previous.get(key, {})
        if prior.get("state") == state:
            states[key] = prior
            continue
        claim = UUID(key)
        parent = prior.get("sequence")
        signature = pending[claim]
        sequence = reused.get(claim)
        if sequence is None:
            if claim not in maxima:
                new_claims.append(
                    dict(**base, id=claim, kind=state["kind"], subject=state["subject"])
                )
            sequence = 1 + maxima.get(claim, 0)
            changes.append(
                dict(
                    **snapshot,
                    claim_id=claim,
                    sequence=sequence,
                    parent=parent,
                    transition=signature,
                    previous=prior.get("state"),
                    current=state,
                )
            )
            for role in ("evidence", "conflicts"):
                for ref in state[role]:
                    citations.append(dict(**snapshot, claim_id=claim, raw_id=raw[ref], role=role))
        states[key] = dict(sequence=sequence, state=state)
    if new_claims:
        conn.execute(insert(claims).on_conflict_do_nothing(), new_claims)
    for value in states.values():
        removed = value["state"]
        if removed["kind"] == "object_scope_unknown" and not removed["active"]:
            attempt = removed["subject"]
            coverage = next(c for c in report["coverage"] if c["attempt"] == attempt)
            operation = next(
                (
                    link
                    for link in report["links"]
                    if link["kind"] == "sdk_s3"
                    and link["origin"] == attempt
                    and link["status"] == "supported"
                ),
                None,
            )
            report["work"].append(
                dict(
                    rule="collection",
                    subject=attempt,
                    scope={k: v for k, v in coverage.items() if k != "attempt"},
                    disposition="operation_observed" if operation else "selector_verified",
                    priority="low",
                    evidence=operation["evidence"] if operation else [attempt],
                )
            )
        if removed["kind"] == "web_read_linked" and removed["status"] == "withdrawn":
            report["work"].append(
                dict(
                    rule="route_read",
                    subject=removed["subject"],
                    disposition=RULES["route_read"]["configuration"]["on_loss"],
                    priority="medium",
                    evidence=sorted(set(removed["evidence"] + removed["conflicts"])),
                )
            )
    conn.execute(snapshots.insert().values(**snapshot, report=report, states=states))
    conn.execute(
        findings.insert().values(
            **snapshot,
            id=uuid5(dataset, "route-review"),
            decision=report["decision"],
            reason=report["reason"],
            status=report["status"],
        )
    )
    if changes:
        conn.execute(revisions.insert(), changes)
    if citations:
        conn.execute(evidence.insert(), citations)
    return states


def frozen(conn: sa.Connection, actor: Actor, dataset: UUID, analysis: UUID) -> Document:
    authorize(conn, actor)
    row = conn.execute(
        sa.select(snapshots.c.report, snapshots.c.states, analyses.c.policy, findings.c.id)
        .select_from(
            snapshots.join(analyses).join(
                findings,
                sa.and_(
                    findings.c.organization_id == snapshots.c.organization_id,
                    findings.c.dataset_id == snapshots.c.dataset_id,
                    findings.c.analysis_id == snapshots.c.analysis_id,
                ),
            )
        )
        .where(scope(snapshots, actor.organization, dataset), snapshots.c.analysis_id == analysis)
    ).one_or_none()
    if row is None:
        raise Problem("Check dataset and saved decision identifiers")
    return dict(report=row.report, states=row.states, policy=row.policy, finding_id=str(row.id))


def diff(before: States, after: States) -> dict[str, list[Document]]:
    groups: dict[str, list[Document]] = {
        k: [] for k in ("added", "removed", "changed", "unchanged")
    }
    for key in sorted(before.keys() | after.keys()):
        old = before.get(key, {}).get("state")
        new = after.get(key, {}).get("state")
        was = old and old["active"]
        now = new and new["active"]
        if not was and not now:
            continue
        group = (
            "added"
            if not was
            else "removed"
            if not now
            else "unchanged"
            if old == new
            else "changed"
        )
        groups[group].append(dict(claim_id=key, before=old, after=new))
    return groups


def records(
    conn: sa.Connection, actor: Actor, dataset: UUID, analysis: UUID, notes_only: bool = False
) -> list[Document]:
    query = sa.select(annotations).where(
        scope(annotations, actor.organization, dataset), annotations.c.analysis_id == analysis
    )
    if notes_only:
        query = query.where(annotations.c.kind == "note")
    return [
        dict(
            id=str(r.id),
            author=str(r.author),
            created_at=r.created_at.isoformat(),
            kind=r.kind,
            content=r.content,
        )
        for r in conn.execute(query.order_by(annotations.c.created_at, annotations.c.id))
    ]


def history(db: sa.Engine, actor: Actor, dataset: UUID) -> Document:
    with db.connect() as conn:
        authorize(conn, actor)
        query = (
            sa.select(
                analyses.c.id,
                analyses.c.cutoff,
                analyses.c.rule_version,
                findings.c.decision,
                findings.c.reason,
            )
            .select_from(analyses.join(findings))
            .where(scope(analyses, actor.organization, dataset))
            .order_by(analyses.c.cutoff, analyses.c.created_at, analyses.c.id)
        )
        items = [
            dict(
                analysis_id=str(r.id),
                as_of=r.cutoff.isoformat(),
                rule_version=r.rule_version,
                decision=r.decision,
                reason=r.reason,
            )
            for r in conn.execute(query)
        ]
        if not items:
            raise Problem("No saved decisions for this dataset")
        return dict(
            snapshots=items,
            revision_count=conn.scalar(
                sa.select(sa.func.count())
                .select_from(revisions)
                .where(scope(revisions, actor.organization, dataset))
            ),
        )


def review(
    db: sa.Engine,
    actor: Actor,
    dataset: UUID,
    analysis: UUID,
    command: str,
    other: UUID | None = None,
    note: str = "",
) -> Document:
    with db.begin() as conn:
        saved = frozen(conn, actor, dataset, analysis)
        if command == "diff" and other:
            newer = frozen(conn, actor, dataset, other)
            return dict(
                before=str(analysis),
                after=str(other),
                claims=diff(saved["states"], newer["states"]),
            )
        if command == "replay":
            from app.storage_v6 import audit

            audit(conn, actor.organization, actor.user, dataset, "private_replay", analysis)
            return dict(**saved, records=records(conn, actor, dataset, analysis))
        if command not in ("note", "handoff"):
            raise Problem("Choose a valid review action")
        content: Document
        if command == "note":
            if not note.strip() or len(note) > 2000 or any(not c.isprintable() for c in note):
                raise Problem("Enter 1 to 2000 printable characters on a single line")
            content = dict(text=note)
        else:
            content = dict(**saved, notes=records(conn, actor, dataset, analysis, True))
        record = uuid4()
        conn.execute(
            annotations.insert().values(
                organization_id=actor.organization,
                dataset_id=dataset,
                analysis_id=analysis,
                id=record,
                author=actor.user,
                kind=command,
                content=content,
            )
        )
        log(conn, actor, dataset, analysis, command, content, record)
        return dict(id=str(record), analysis_id=str(analysis), kind=command, content=content)
