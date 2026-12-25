"""Read-only, workspace-authorized review of published lab decisions."""

import base64
import hmac
import json
import secrets
import time
from collections import deque
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from threading import Lock
from typing import Annotated, Any
from uuid import UUID

import sqlalchemy as sa
from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response

from app import detections, explorer
from app.bundle import Problem, instant
from app.database import memberships, users
from app.inspection import (
    Bound,
    Context,
    ContextQuery,
    Evidence,
    Revisions,
    context,
    evidence,
    revisions,
)
from app.links import shift
from app.notebook import Annotation, Export, Notebook, Pin
from app.review_models import (
    Decision,
    Delivery,
    PageQuery,
    QueueEntry,
    QueuePage,
    SnapshotQuery,
    SourcePage,
    TimelinePage,
    TimelineQuery,
)

MAX_RANGE = timedelta(days=31)
Doc = dict[str, Any]
MISSING = "Case unavailable"


class Budget:
    """Per-account sliding window for the single-process local API."""

    def __init__(self, limit: int = 120) -> None:
        self.limit = limit
        self.lock = Lock()
        self.windows: dict[UUID, deque[float]] = {}

    def check(self, user: UUID) -> None:
        with self.lock:
            now = time.monotonic()
            window = self.windows.setdefault(user, deque())
            while window and window[0] <= now - 60:
                window.popleft()
            if len(window) >= self.limit:
                raise HTTPException(
                    429, "Review request limit reached", headers={"Retry-After": "60"}
                )
            window.append(now)


def timestamp(value: str) -> datetime:
    try:
        return instant(value)
    except Problem:
        raise HTTPException(422, "Use an ISO timestamp with an explicit offset") from None


@dataclass
class Review:
    conn: sa.Connection
    org: UUID
    user: UUID
    request: Request
    secret: bytes

    def context(self) -> list[Any]:
        return [
            str(self.user),
            str(self.org),
            self.request.url.path,
            sorted(
                [k, v] for k, v in self.request.query_params.items() if k not in ("cursor", "limit")
            ),
        ]

    def encode(self, position: Doc) -> str:
        data = json.dumps([self.context(), position], separators=(",", ":")).encode()
        return base64.urlsafe_b64encode(hmac.digest(self.secret, data, "sha256") + data).decode()

    def decode(self, cursor: str | None) -> Doc:
        if not cursor:
            return {"until": datetime.now(UTC).isoformat()}
        try:
            raw = base64.b64decode(cursor, altchars=b"-_", validate=True)
            data = raw[32:]
            if not hmac.compare_digest(raw[:32], hmac.digest(self.secret, data, "sha256")):
                raise ValueError
            context, position = json.loads(data)
            if (
                context != self.context()
                or not isinstance(position, dict)
                or datetime.now(UTC) - timestamp(position["until"]) > timedelta(minutes=15)
            ):
                raise ValueError
            return position
        except (ValueError, TypeError, KeyError):
            raise HTTPException(422, "Invalid or expired cursor") from None


def queue_page(review: Review, params: PageQuery) -> QueuePage:
    pos = review.decode(params.cursor)
    rows = review.conn.execute(
        sa.text("""
        WITH current_entries AS (
          SELECT DISTINCT ON (case_id) * FROM review_queue
          WHERE organization_id=:org AND updated_at<=:until
          ORDER BY case_id,sequence DESC
        )
        SELECT * FROM current_entries
        WHERE (updated_at,case_id)<(CAST(:stamp AS timestamptz),CAST(:key AS uuid))
        ORDER BY updated_at DESC,case_id DESC LIMIT :limit
    """),
        dict(
            org=review.org,
            until=timestamp(pos["until"]),
            stamp=pos.get("stamp", "infinity"),
            key=pos.get("id", str(UUID(int=0))),
            limit=params.limit + 1,
        ),
    ).all()
    entries = []
    for row in rows[: params.limit]:
        before = row.prior_claims or {}
        refs = set(row.refs)
        changed = sorted(
            k
            for k in before.keys() | row.claims.keys()
            if before.get(k) != row.claims.get(k)
            and refs.intersection(before.get(k, []) + row.claims.get(k, []))
        )
        signal = {"exposure": "package", "collection": "application", "route_read": "web"}.get(
            row.rule, "runtime" if row.origin.startswith("runtime-lab/") else "cloud"
        )
        entries.append(
            QueueEntry.model_validate(
                dict(
                    case_id=row.case_id,
                    dataset_id=row.dataset_id,
                    analysis_id=row.analysis_id,
                    service=row.service,
                    rule=row.rule,
                    rule_version=row.rule_version,
                    catalog_version=row.version,
                    priority=row.priority,
                    disposition=row.disposition,
                    first_signal=signal,
                    reason=row.reason,
                    first_at=row.first_at,
                    as_of=row.cutoff,
                    updated_at=row.updated_at,
                    changed_claims=changed,
                    sequence=row.sequence,
                )
            )
        )
    cursor = None
    if len(rows) > params.limit:
        last = entries[-1]
        cursor = review.encode(
            dict(until=pos["until"], stamp=last.updated_at.isoformat(), id=str(last.case_id))
        )
    return QueuePage(items=entries, next_cursor=cursor)


def source_page(review: Review, params: PageQuery) -> SourcePage:
    pos = review.decode(params.cursor)
    until = timestamp(pos["until"])
    rows = review.conn.execute(
        sa.text("""
        WITH deliveries AS (
          SELECT DISTINCT ON (dataset_id) * FROM review_runs
          WHERE organization_id=:org AND started_at<=:until AND dataset_id>CAST(:after AS uuid)
          ORDER BY dataset_id,started_at DESC,id DESC LIMIT :limit
        )
        SELECT r.*,good.checkpoint AS previous,good.finished_at AS last_success FROM deliveries r
        LEFT JOIN LATERAL (
          SELECT checkpoint,finished_at FROM review_runs
          WHERE organization_id=r.organization_id AND dataset_id=r.dataset_id
            AND finished_at<=:until AND rejected=0 AND conflicting=0
          ORDER BY finished_at DESC,id DESC LIMIT 1
        ) good ON true ORDER BY r.dataset_id
    """),
        dict(
            org=review.org,
            until=until,
            after=pos.get("id", str(UUID(int=0))),
            limit=params.limit + 1,
        ),
    ).all()
    metrics = {
        (r.dataset_id, r.source): r
        for r in review.conn.execute(
            sa.text("""
        SELECT dataset_id,source,count(*) AS accepted,max(ingested_at) AS accepted_at,
          max(available_at) AS available,
          (array_agg(extract(epoch FROM available_at-event_time)
            ORDER BY available_at DESC,event_time DESC))[1] AS lag
        FROM review_inputs WHERE organization_id=:org AND ingested_at<=:until
          AND dataset_id=ANY(CAST(:ids AS uuid[])) GROUP BY dataset_id,source
    """),
            dict(org=review.org, until=until, ids=[r.dataset_id for r in rows[: params.limit]]),
        )
    }
    entries = []
    for row in rows[: params.limit]:
        names = {source for dataset, source in metrics if dataset == row.dataset_id} | {
            c["source"] for c in row.intervals
        }
        sources = []
        for name in sorted(names):
            counts = metrics.get((row.dataset_id, name))
            coverage = [
                dict(
                    source=name,
                    resource=c.get("scope", c.get("bucket")),
                    action=c.get("action"),
                    start=c["start"],
                    end=c["end"],
                    available_at=c.get("available_at"),
                    status=c["status"],
                )
                for c in row.intervals
                if c["source"] == name
            ]
            sources.append(
                dict(
                    source=name,
                    accepted=counts.accepted if counts else 0,
                    last_accepted_at=counts.accepted_at if counts else None,
                    last_available_at=counts.available if counts else None,
                    lag_seconds=counts.lag if counts else None,
                    coverage=coverage,
                )
            )
        entries.append(
            Delivery.model_validate(
                dict(
                    dataset_id=row.dataset_id,
                    run_id=row.id,
                    parser_version=row.parser_version,
                    status="incomplete"
                    if not row.finished_at
                    else "partial"
                    if row.rejected or row.conflicting
                    else "complete",
                    checkpoint=row.checkpoint,
                    rejected=row.rejected,
                    conflicting=row.conflicting,
                    last_successful_checkpoint=row.previous,
                    last_success_at=row.last_success,
                    sources=sources,
                )
            )
        )
    cursor = (
        review.encode(dict(until=pos["until"], id=str(entries[-1].dataset_id)))
        if len(rows) > params.limit
        else None
    )
    return SourcePage(items=entries, next_cursor=cursor)


def snapshot(
    review: Review, case_id: UUID, query: SnapshotQuery, pinned: UUID | None = None
) -> Decision:
    return load_decision(review.conn, review.org, case_id, query, pinned)


def load_decision(
    conn: sa.Connection, org: UUID, case_id: UUID, query: SnapshotQuery, pinned: UUID | None = None
) -> Decision:
    cutoff = timestamp(query.as_of) if query.as_of is not None else None
    report = conn.scalar(
        sa.text("""
        SELECT s.report FROM review_snapshots s
        WHERE s.organization_id=:org AND s.cutoff<=coalesce(CAST(:cutoff AS timestamptz),'infinity')
          AND (CAST(:pin AS uuid) IS NULL OR s.analysis_id=:pin)
          AND EXISTS (SELECT 1 FROM review_queue q
             WHERE q.organization_id=s.organization_id AND q.dataset_id=s.dataset_id
               AND q.case_id=:case AND q.cutoff<=s.cutoff
               AND (q.analysis_id=s.analysis_id OR q.updated_at<=s.published_at))
        ORDER BY s.cutoff DESC,s.published_at DESC,s.analysis_id DESC LIMIT 1
    """),
        dict(org=org, case=case_id, cutoff=cutoff, pin=pinned or query.analysis_id),
    )
    if report is None:
        raise HTTPException(404, MISSING)
    return Decision.model_validate(dict(case_id=case_id, **report))


def timeline_page(review: Review, case_id: UUID, query: TimelineQuery) -> TimelinePage:
    pos = review.decode(query.cursor)
    decision = snapshot(review, case_id, query, UUID(pos["pin"]) if "pin" in pos else None)
    end = timestamp(query.end) if query.end is not None else decision.as_of
    start = timestamp(query.start) if query.start is not None else shift(end, -MAX_RANGE)
    if end > decision.as_of or start > end or end - start > MAX_RANGE:
        raise HTTPException(422, "Use a time range up to 31 days ending at or before the snapshot")
    pairs = sorted(
        ((r.time if query.order == "event" else r.available_at, r.ref), r)
        for r in decision.evidence
        if not query.source or r.source == query.source
    )
    after = (timestamp(pos["stamp"]), pos["ref"]) if "ref" in pos else None
    matches = [
        (key, row) for key, row in pairs if start <= key[0] <= end and (not after or key > after)
    ]
    cursor = None
    if len(matches) > query.limit:
        (stamp, ref), _ = matches[query.limit - 1]
        cursor = review.encode(
            dict(
                until=pos["until"], pin=str(decision.analysis_id), stamp=stamp.isoformat(), ref=ref
            )
        )
    return TimelinePage(
        case_id=case_id,
        analysis_id=decision.analysis_id,
        as_of=decision.as_of,
        start=start,
        end=end,
        order=query.order,
        next_cursor=cursor,
        items=[row for _, row in matches[: query.limit]],
    )


def register(
    router: APIRouter, account: Callable[[Request], UUID], same_origin: Callable[[Request], None]
) -> None:
    key = secrets.token_bytes(32)
    budget = Budget()

    def authorized(request: Request, user: Annotated[UUID, Depends(account)]) -> Iterator[Review]:
        budget.check(user)
        if len(request.query_params.multi_items()) != len(request.query_params):
            raise HTTPException(422, "Duplicate filter")
        db: sa.Engine = request.app.state.db
        with db.connect().execution_options(isolation_level="REPEATABLE READ") as conn:
            memberships_now = conn.execute(
                sa.select(memberships.c.organization_id, memberships.c.role)
                .select_from(users.join(memberships))
                .where(users.c.id == user, users.c.active)
            ).all()
            if len(memberships_now) != 1 or memberships_now[0].role not in ("analyst", "admin"):
                raise HTTPException(403, "Analyst membership required")
            expected = request.headers.get("X-Workspace")
            if expected is not None and expected != str(memberships_now[0].organization_id):
                raise HTTPException(403, "Workspace changed")
            yield Review(conn, memberships_now[0].organization_id, user, request, key)

    Access = Annotated[Review, Depends(authorized)]

    @router.get("/investigations")
    def investigations(review: Access, query: Annotated[explorer.Search, Query()]) -> Doc:
        return explorer.catalog(review.conn, review.org, review.user, query)

    @router.get("/investigations/{dataset_id}")
    def open_investigation(dataset_id: UUID, review: Access) -> Doc:
        return explorer.inspect(review.conn, review.org, review.user, dataset_id)

    @router.post(
        "/investigations/{dataset_id}/revisions",
        dependencies=[Depends(same_origin)],
        status_code=201,
    )
    def revise_case(dataset_id: UUID, review: Access, body: explorer.Revision) -> Doc:
        return explorer.append(review.conn, review.org, review.user, dataset_id, body)

    @router.get("/cases")
    def cases(review: Access, query: Annotated[PageQuery, Query()]) -> QueuePage:
        return queue_page(review, query)

    @router.get("/detections/{dataset_id}")
    def detection_report(
        dataset_id: UUID, review: Access, query: Annotated[detections.Filters, Query()]
    ) -> Doc:
        return detections.report(review.conn, review.org, review.user, dataset_id, query)

    @router.get("/sources")
    def sources(review: Access, query: Annotated[PageQuery, Query()]) -> SourcePage:
        return source_page(review, query)

    @router.get("/cases/{case_id}")
    def detail(case_id: UUID, review: Access, query: Annotated[SnapshotQuery, Query()]) -> Decision:
        return snapshot(review, case_id, query)

    @router.get("/cases/{case_id}/timeline")
    def timeline(
        case_id: UUID, review: Access, query: Annotated[TimelineQuery, Query()]
    ) -> TimelinePage:
        return timeline_page(review, case_id, query)

    @router.get("/cases/{case_id}/history")
    def history(case_id: UUID, review: Access, query: Annotated[ContextQuery, Query()]) -> Context:
        return context(
            review, snapshot(review, case_id, SnapshotQuery(analysis_id=query.analysis_id)), query
        )

    @router.get("/evidence/{evidence_id}")
    def inspect_record(
        evidence_id: UUID, review: Access, query: Annotated[Bound, Query()]
    ) -> Evidence:
        saved = snapshot(review, query.case_id, SnapshotQuery(analysis_id=query.analysis_id))
        result = evidence(review, saved, evidence_id)
        Notebook(review.conn, review.org, review.user, saved).log(
            "evidence_view", evidence_id, result.digest
        )
        review.conn.commit()
        return result

    @router.get("/claims/{claim_id}/revisions")
    def compare_claim(
        claim_id: UUID, review: Access, query: Annotated[Bound, Query()]
    ) -> Revisions:
        saved = snapshot(review, query.case_id, SnapshotQuery(analysis_id=query.analysis_id))
        return revisions(review, saved, claim_id)

    def notebook(review: Review, case_id: UUID, pin: Pin) -> Notebook:
        saved = snapshot(review, case_id, SnapshotQuery(analysis_id=pin.analysis_id))
        return Notebook(review.conn, review.org, review.user, saved)

    @router.get("/cases/{case_id}/notes")
    def annotations(case_id: UUID, review: Access, query: Annotated[Pin, Query()]) -> Doc:
        book = notebook(review, case_id, query)
        result = book.read(snapshot(review, case_id, SnapshotQuery()).analysis_id)
        review.conn.commit()
        return result

    @router.post("/cases/{case_id}/notes", dependencies=[Depends(same_origin)], status_code=201)
    def annotate(case_id: UUID, review: Access, body: Annotation) -> Doc:
        book = notebook(review, case_id, body)
        try:
            key = book.append(body)
        except sa.exc.OperationalError as exc:
            # At repeatable read two writers can race on the same parent.
            if getattr(exc.orig, "sqlstate", None) == "40001" and body.previous:
                raise HTTPException(409, "Note already revised") from None
            raise
        review.conn.commit()
        return dict(
            schema_version="review-v1", id=key, case_id=case_id, analysis_id=body.analysis_id
        )

    @router.post("/cases/{case_id}/exports", dependencies=[Depends(same_origin)])
    def download(case_id: UUID, review: Access, body: Export) -> Response:
        from app.handoff import export

        book = notebook(review, case_id, body)
        key, content = export(book, body)
        review.conn.commit()
        ext, mime = (
            ("md", "text/markdown") if body.format == "markdown" else ("json", "application/json")
        )
        return Response(
            content,
            media_type=mime,
            headers={
                "Cache-Control": "no-store",
                "X-Content-Type-Options": "nosniff",
                "Content-Disposition": f'attachment; filename="handoff-{key}.{ext}"',
                "X-Report-ID": str(key),
            },
        )
