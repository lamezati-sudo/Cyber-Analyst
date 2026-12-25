"""Read published observations and claim transitions in a single authorized snapshot."""

from typing import TYPE_CHECKING, Any, Literal
from uuid import UUID

import sqlalchemy as sa
from fastapi import HTTPException
from pydantic import AwareDatetime

from app.review_models import Contract, Decision, Link, Page, PageQuery, Source

if TYPE_CHECKING:
    from app.review_api import Review


class Bound(Contract):
    analysis_id: UUID
    case_id: UUID


class ContextQuery(PageQuery):
    analysis_id: UUID


class Cutoff(Contract):
    analysis_id: UUID
    as_of: AwareDatetime
    rule_version: str


class State(Contract):
    kind: str
    subject: str
    status: Literal["supported", "unresolved", "conflicted", "withdrawn"]
    active: bool
    reason: str
    evidence: list[str]
    conflicts: list[str]


class Claim(Contract):
    state: State
    sequence: int


class Context(Page):
    case_id: UUID
    analysis_id: UUID
    items: list[Cutoff]
    claims: dict[UUID, Claim]
    own_notes: int


class Evidence(Bound):
    schema_version: Literal["review-v1"] = "review-v1"
    raw_id: UUID
    producer: str
    source_event_id: str
    source: Source
    run_id: UUID
    line: int
    ingested_at: AwareDatetime
    digest: str
    manifest_digest: str
    parser_version: str
    normalization_version: str
    original_time: str
    original_availability: str
    event_time: AwareDatetime
    available_at: AwareDatetime
    category: str
    action: str
    outcome: str | None
    fields: dict[str, str | int | list[str] | None]
    matches: list[Link]


class Change(Cutoff):
    sequence: int
    state: State
    unchanged: list[str]
    added: list[str]
    removed: list[str]


class Revisions(Bound):
    schema_version: Literal["review-v1"] = "review-v1"
    claim_id: UUID
    changes: list[Change]


def missing() -> HTTPException:
    return HTTPException(404, "Record unavailable")


def evidence(view: Review, decision: Decision, raw_id: UUID) -> Evidence:
    item = next((r for r in decision.evidence if r.raw_reference == raw_id), None)
    if not item:
        raise missing()
    row = (
        view.conn.execute(
            sa.text("""
       SELECT * FROM review_evidence WHERE organization_id=:org AND dataset_id=:dataset
         AND analysis_id=:pin AND raw_id=:raw AND parser_version=:parser
    """),
            dict(
                org=view.org,
                dataset=decision.dataset_id,
                pin=decision.analysis_id,
                raw=raw_id,
                parser=item.parser,
            ),
        )
        .mappings()
        .first()
    )
    if row is None:
        raise missing()
    data = dict(row)
    del data["organization_id"], data["dataset_id"]
    return Evidence.model_validate(
        dict(
            **data,
            case_id=decision.case_id,
            matches=[link for link in decision.links if item.ref in link.evidence],
        )
    )


def context(view: Review, decision: Decision, query: ContextQuery) -> Context:
    position = view.decode(query.cursor)
    params = dict(
        org=view.org, dataset=decision.dataset_id, case=decision.case_id, pin=decision.analysis_id
    )
    states = view.conn.scalar(
        sa.text("""
        SELECT states FROM review_states WHERE organization_id=:org AND dataset_id=:dataset AND analysis_id=:pin
    """),
        params,
    )
    own = view.conn.scalar(
        sa.text("""
        SELECT count(*) FROM review_note_index WHERE organization_id=:org AND dataset_id=:dataset
           AND analysis_id=:pin AND author=:user
    """),
        {**params, "user": view.user},
    )
    # Expose only cutoff metadata for navigation. Later claims, links and notes
    # must never appear in the selected historical decision.
    rows = view.conn.execute(
        sa.text("""
        SELECT s.analysis_id,s.cutoff,s.published_at,s.rule_version FROM review_states s
        WHERE s.organization_id=:org AND s.dataset_id=:dataset AND s.published_at<=:until
          AND (s.cutoff,s.published_at,s.analysis_id)<(CAST(:time AS timestamptz),CAST(:published AS timestamptz),CAST(:id AS uuid))
          AND EXISTS (SELECT 1 FROM review_queue q WHERE q.organization_id=s.organization_id
            AND q.dataset_id=s.dataset_id AND q.case_id=:case AND q.cutoff<=s.cutoff
            AND (q.analysis_id=s.analysis_id OR q.updated_at<=s.published_at))
        ORDER BY s.cutoff DESC,s.published_at DESC,s.analysis_id DESC LIMIT :limit
    """),
        {
            **params,
            "until": position["until"],
            "time": position.get("time", "infinity"),
            "published": position.get("published", "infinity"),
            "id": position.get("id", str(UUID(int=0))),
            "limit": query.limit + 1,
        },
    ).all()
    cursor = None
    if len(rows) > query.limit:
        last = rows[query.limit - 1]
        cursor = view.encode(
            dict(
                until=position["until"],
                time=last.cutoff.isoformat(),
                published=last.published_at.isoformat(),
                id=str(last.analysis_id),
            )
        )
    return Context.model_validate(
        dict(
            case_id=decision.case_id,
            analysis_id=decision.analysis_id,
            items=[
                dict(analysis_id=r.analysis_id, as_of=r.cutoff, rule_version=r.rule_version)
                for r in rows[: query.limit]
            ],
            claims=states,
            own_notes=own,
            next_cursor=cursor,
        )
    )


def revisions(view: Review, decision: Decision, claim_id: UUID) -> Revisions:
    # Only compare published prefixes of this exact input, parser and rule branch.
    # An unrelated backfill with an earlier timestamp is not an ancestor.
    rows = view.conn.execute(
        sa.text("""
        SELECT DISTINCT ON (s.cutoff) s.analysis_id,s.cutoff,s.rule_version,s.states
        FROM review_states s
        JOIN review_states pin ON pin.organization_id=s.organization_id AND pin.dataset_id=s.dataset_id
        JOIN review_snapshots a ON a.organization_id=s.organization_id AND a.dataset_id=s.dataset_id AND a.analysis_id=s.analysis_id
        JOIN review_snapshots b ON b.organization_id=pin.organization_id AND b.dataset_id=pin.dataset_id AND b.analysis_id=pin.analysis_id
        WHERE s.organization_id=:org AND s.dataset_id=:dataset AND pin.analysis_id=:pin
          AND s.cutoff<=pin.cutoff AND s.published_at<=pin.published_at
          AND s.rule_version=pin.rule_version AND s.policy=pin.policy
          AND (b.report->'evidence') @> (a.report->'evidence')
          AND (b.report->'selectors') @> (a.report->'selectors')
          AND EXISTS (SELECT 1 FROM review_queue q WHERE q.organization_id=s.organization_id
            AND q.dataset_id=s.dataset_id AND q.case_id=:case AND q.cutoff<=s.cutoff
            AND (q.analysis_id=s.analysis_id OR q.updated_at<=s.published_at))
        ORDER BY s.cutoff DESC,s.published_at DESC,s.analysis_id DESC LIMIT 101
    """),
        dict(
            org=view.org,
            dataset=decision.dataset_id,
            case=decision.case_id,
            pin=decision.analysis_id,
        ),
    ).all()
    key = str(claim_id)
    if not rows or key not in rows[0].states:
        raise missing()
    if len(rows) > 100:
        raise HTTPException(422, "Select an earlier cutoff to compare up to 100 snapshots")
    previous: dict[str, Any] = {}
    changes = []
    for row in reversed(rows):
        current = row.states
        if key in current and current[key] != previous.get(key):

            def active(states: dict[str, Any]) -> set[str]:
                return {k for k, v in states.items() if v["state"]["active"]}

            old, new = active(previous), active(current)
            changes.append(
                Change(
                    analysis_id=row.analysis_id,
                    as_of=row.cutoff,
                    rule_version=row.rule_version,
                    sequence=current[key]["sequence"],
                    state=State.model_validate(current[key]["state"]),
                    unchanged=sorted(
                        current[k]["state"]["kind"] for k in new & old if current[k] == previous[k]
                    ),
                    added=sorted(current[k]["state"]["kind"] for k in new - old),
                    removed=sorted(previous[k]["state"]["kind"] for k in old - new),
                )
            )
        previous = current
    return Revisions(
        case_id=decision.case_id,
        analysis_id=decision.analysis_id,
        claim_id=claim_id,
        changes=changes,
    )
