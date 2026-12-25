"""Scoped investigation search and optimistic, append-only case handoffs."""

from datetime import timedelta
from ipaddress import ip_address
from typing import Any, Literal, Self
from uuid import UUID

import sqlalchemy as sa
from fastapi import HTTPException
from pydantic import AwareDatetime, BaseModel, ConfigDict, Field, model_validator

from app.database import datasets, memberships, users
from app.storage_v6 import audit
from app.storage_v7 import files, journal, pivots

Doc = dict[str, Any]


class Search(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    kind: Literal["all", "ip", "account", "device", "resource", "event", "alert"] = "all"
    term: str = Field(default="", max_length=500)
    start: AwareDatetime
    end: AwareDatetime

    @model_validator(mode="after")
    def check(self) -> Self:
        if not timedelta(0) < self.end - self.start <= timedelta(days=31):
            raise ValueError("Invalid interval")
        if bool(self.term) != (self.kind != "all") or not self.term.isprintable():
            raise ValueError("Expected pivot value")
        if self.kind == "ip":
            self.term = str(ip_address(self.term))
        return self


class Revision(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    analysis: UUID
    case_id: UUID
    previous: int = Field(ge=0, le=100000, strict=True)
    search: Search
    title: str = Field(min_length=1, max_length=140)
    description: str = Field(min_length=1, max_length=1500)
    severity: Literal["low", "medium", "high", "critical"]
    status: Literal["Open", "Investigating", "Waiting", "Closed"]
    owner: UUID
    team: Literal["Security operations", "Identity", "Cloud", "Endpoint"]
    conclusion: str = Field(max_length=1500)
    next_steps: str = Field(max_length=1500)
    note: str = Field(min_length=1, max_length=1500)
    citations: list[str] = Field(min_length=1, max_length=100)

    @model_validator(mode="after")
    def validate_body(self) -> Self:
        if self.status == "Closed" and not self.conclusion:
            raise ValueError("Conclusion required")
        if self.status != "Closed" and not self.next_steps:
            raise ValueError("Next step required")
        if len(set(self.citations)) != len(self.citations):
            raise ValueError("Duplicate citation")
        for value in (self.title, self.description, self.note, self.conclusion, self.next_steps):
            if any(not line.isprintable() for line in value.split("\n")):
                raise ValueError("Invalid text")
        return self


def matches(conn: sa.Connection, org: UUID, search: Search) -> dict[UUID, list[str]]:
    p = pivots.c
    stmt = sa.select(p.dataset_id, p.ref).where(
        p.organization_id == org, p.at >= search.start, p.at < search.end
    )
    if search.kind != "all":
        stmt = stmt.where(p.kind == search.kind, p.term == search.term.casefold())
    else:
        stmt = stmt.where(p.kind == "event")
    result: dict[UUID, list[str]] = {}
    for row in conn.execute(stmt.distinct().order_by(p.dataset_id, p.ref)):
        result.setdefault(row.dataset_id, []).append(row.ref)
    return result


def roster(conn: sa.Connection, org: UUID) -> dict[str, str]:
    rows = conn.execute(
        sa.select(users.c.id, users.c.display_name)
        .select_from(users.join(memberships))
        .where(
            memberships.c.organization_id == org,
            memberships.c.role.in_(["admin", "analyst"]),
            users.c.active,
        )
    )
    return {str(r.id): r.display_name for r in rows}


def catalog(conn: sa.Connection, org: UUID, user: UUID, search: Search) -> Doc:
    hits = matches(conn, org, search)
    rows = conn.execute(
        sa.select(files.c.dataset_id, files.c.analysis_id, datasets.c.case_label, files.c.document)
        .select_from(
            files.join(
                datasets,
                sa.and_(
                    files.c.organization_id == datasets.c.organization_id,
                    files.c.dataset_id == datasets.c.id,
                ),
            )
        )
        .where(files.c.organization_id == org, files.c.dataset_id.in_(hits.keys()))
        .order_by(datasets.c.case_label.desc())
    )
    runs = []
    for row in rows:
        d = row.document
        refs = hits[row.dataset_id]
        runs.append(
            dict(
                dataset=row.dataset_id,
                analysis=row.analysis_id,
                label=row.case_label,
                hits=refs,
                alerts=[f["rule"] for f in d["findings"]],
                coverage=d["impact"]["coverage"],
                last=max(x["received"] for x in d["records"].values()),
                cutoff=d["cutoff"],
            )
        )
    latest = conn.execute(
        sa.text("""
        SELECT DISTINCT ON (dataset_id,case_id) dataset_id,case_id,revision,body,created_at
        FROM case_journal WHERE organization_id=:org
        ORDER BY dataset_id,case_id,revision DESC
    """),
        dict(org=org),
    ).all()
    return dict(
        user=user,
        owners=roster(conn, org),
        runs=runs,
        cases=[
            dict(
                dataset=x.dataset_id,
                case_id=x.case_id,
                revision=x.revision,
                created_at=x.created_at,
                **{
                    key: x.body[key]
                    for key in ("title", "owner_name", "team", "severity", "status", "search")
                },
            )
            for x in latest
        ],
    )


def inspect(conn: sa.Connection, org: UUID, user: UUID, dataset: UUID) -> Doc:
    row = conn.execute(
        sa.select(files).where(files.c.organization_id == org, files.c.dataset_id == dataset)
    ).one_or_none()
    if not row:
        raise HTTPException(404, "Investigation unavailable")
    revisions = conn.execute(
        sa.select(journal)
        .where(
            journal.c.organization_id == org,
            journal.c.dataset_id == dataset,
            journal.c.analysis_id == row.analysis_id,
        )
        .order_by(journal.c.created_at, journal.c.revision)
    )
    history = [
        dict(**x.body, actor=x.actor, revision=x.revision, created_at=x.created_at)
        for x in revisions
    ]
    audit(conn, org, user, dataset, "investigation_read", row.analysis_id)
    conn.commit()
    return dict(**row.document, analysis=row.analysis_id, history=history)


def append(conn: sa.Connection, org: UUID, user: UUID, dataset: UUID, body: Revision) -> Doc:
    scope = dict(organization_id=org, dataset_id=dataset, analysis_id=body.analysis)
    doc = conn.scalar(sa.select(files.c.document).filter_by(**scope))
    if not doc:
        raise HTTPException(404, "Investigation unavailable")
    members = roster(conn, org)
    if str(body.owner) not in members or not set(body.citations) <= doc["records"].keys():
        raise HTTPException(422, "Invalid owner or evidence")
    if dataset not in matches(conn, org, body.search):
        raise HTTPException(422, "Search does not include this investigation")
    scope.update(case_id=body.case_id)
    prior = conn.execute(
        sa.select(journal).filter_by(**scope).order_by(journal.c.revision.desc()).limit(1)
    ).first()
    if (prior.revision if prior else 0) != body.previous:
        raise HTTPException(409, "Reload the latest revision")
    data = body.model_dump(mode="json")
    if prior and data["search"] != prior.body["search"]:
        raise HTTPException(422, "Keep the original investigation query")
    data.update(actor_name=members[str(user)], owner_name=members[str(body.owner)])
    try:
        conn.execute(
            journal.insert().values(
                **scope, revision=body.previous + 1, actor=user, owner=body.owner, body=data
            )
        )
        audit(conn, org, user, dataset, "case_revision", body.case_id)
        conn.commit()
    except sa.exc.DBAPIError as exc:
        if getattr(exc.orig, "sqlstate", None) in ("23505", "40001"):
            raise HTTPException(409, "Reload the latest revision") from None
        raise
    return dict(case_id=body.case_id, revision=body.previous + 1)
