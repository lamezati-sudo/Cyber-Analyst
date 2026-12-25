"""Append-only annotations for an authorized published case decision."""

from dataclasses import dataclass
from typing import Any, Literal
from uuid import UUID, uuid4, uuid5

import sqlalchemy as sa
from fastapi import HTTPException
from pydantic import Field, field_validator
from sqlalchemy.dialects.postgresql import insert

from app.bundle import digest
from app.database import users
from app.review_models import Contract, Decision
from app.storage_v6 import audit, notes, reports


class Pin(Contract):
    analysis_id: UUID


class Annotation(Pin):
    body: str = Field(min_length=1, max_length=2000)
    assessment: Literal["follow_up", "escalate", "review_context"]
    citations: list[UUID] = Field(min_length=1, max_length=20)
    previous: UUID | None = None

    @field_validator("body")
    @classmethod
    def printable(cls, value: str) -> str:
        if not value.strip() or not value.isprintable():
            raise ValueError("Use printable plain text")
        return value.strip()


class Export(Pin):
    format: Literal["json", "markdown"]
    report_id: UUID | None = None


@dataclass
class Notebook:
    conn: sa.Connection
    org: UUID
    user: UUID
    saved: Decision

    def scope(self) -> dict[str, UUID]:
        return dict(
            organization_id=self.org,
            dataset_id=self.saved.dataset_id,
            case_id=self.saved.case_id,
            analysis_id=self.saved.analysis_id,
        )

    def log(self, action: str, target: UUID, checksum: str | None = None) -> None:
        audit(
            self.conn,
            self.org,
            self.user,
            self.saved.dataset_id,
            action,
            target,
            self.saved.analysis_id,
            self.saved.case_id,
            checksum,
        )

    def append(self, value: Annotation) -> UUID:
        allowed = {r.raw_reference for r in self.saved.evidence}
        if len(set(value.citations)) != len(value.citations) or not set(value.citations) <= allowed:
            raise HTTPException(422, "Check citations against this decision")
        if value.previous:
            owner = self.conn.scalar(
                sa.select(notes.c.author).filter_by(**self.scope(), id=value.previous)
            )
            if owner != self.user:
                raise HTTPException(404, "Note unavailable")
        key = uuid4()
        result = self.conn.scalar(
            insert(notes)
            .values(
                **self.scope(),
                id=key,
                author=self.user,
                previous=value.previous,
                assessment=value.assessment,
                body=value.body,
                citations=[str(c) for c in value.citations],
            )
            .on_conflict_do_nothing()
            .returning(notes.c.id)
        )
        if result is None:
            raise HTTPException(409, "Note already revised")
        self.log(
            "note_edit" if value.previous else "note_create",
            key,
            digest(value.model_dump_json().encode()),
        )
        return key

    def assessments(self) -> list[dict[str, Any]]:
        # Neither note text nor author identity is read during serialization.
        rows = self.conn.execute(
            sa.select(
                notes.c.id,
                notes.c.previous,
                notes.c.assessment,
                notes.c.citations,
                notes.c.created_at,
            )
            .filter_by(**self.scope())
            .order_by(notes.c.created_at, notes.c.id)
        ).all()
        replaced = {r.previous for r in rows}
        return [
            dict(
                id=str(r.id),
                assessment=r.assessment,
                citations=r.citations,
                created_at=r.created_at.isoformat(),
            )
            for r in rows
            if r.id not in replaced
        ]

    def report_id(self, assessments: list[dict[str, Any]]) -> UUID:
        return uuid5(
            self.saved.case_id,
            "redacted-v1/"
            + str(self.org)
            + "/"
            + str(self.saved.analysis_id)
            + "/"
            + ",".join(r["id"] for r in assessments),
        )

    def read(self, latest: UUID) -> dict[str, Any]:
        rows = self.conn.execute(
            sa.select(notes, users.c.display_name)
            .filter_by(**self.scope())
            .join(users, notes.c.author == users.c.id)
            .order_by(notes.c.created_at, notes.c.id)
        ).all()
        replaced = {r.previous for r in rows}
        items = [
            dict(
                id=r.id,
                author=r.display_name,
                created_at=r.created_at,
                assessment=r.assessment,
                body=r.body,
                citations=r.citations,
                previous=r.previous,
                superseded=r.id in replaced,
                editable=r.author == self.user and r.id not in replaced,
            )
            for r in rows
        ]
        current = self.report_id(self.assessments())
        archives = self.conn.execute(
            sa.select(reports.c.id, reports.c.analysis_id, reports.c.created_at)
            .where(
                reports.c.organization_id == self.org,
                reports.c.dataset_id == self.saved.dataset_id,
                reports.c.case_id == self.saved.case_id,
                sa.or_(
                    reports.c.analysis_id == self.saved.analysis_id,
                    sa.literal(latest == self.saved.analysis_id),
                ),
            )
            .order_by(reports.c.created_at.desc(), reports.c.id)
        ).all()
        self.log("notes_view", self.saved.analysis_id)
        return dict(
            schema_version="review-v1",
            case_id=self.saved.case_id,
            analysis_id=self.saved.analysis_id,
            notes=items,
            archives=[
                dict(
                    id=r.id,
                    analysis_id=r.analysis_id,
                    created_at=r.created_at,
                    superseded=self.saved.analysis_id != latest or r.id != current,
                )
                for r in archives
            ],
        )
