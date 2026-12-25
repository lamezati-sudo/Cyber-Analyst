"""Read only the public projection of an explicitly published detection run."""

from typing import Any
from uuid import UUID

import sqlalchemy as sa
from fastapi import HTTPException
from pydantic import BaseModel, ConfigDict, Field

from app.storage_v6 import audit


class Filters(BaseModel):
    model_config = ConfigDict(extra="forbid")
    q: str = Field(default="", max_length=80)
    ref: str | None = Field(default=None, pattern=r"^[a-zA-Z0-9_-]{1,80}$")


def report(
    conn: sa.Connection, org: UUID, user: UUID, dataset: UUID, filters: Filters
) -> dict[str, Any]:
    result = conn.execute(
        sa.text("""
        SELECT analysis_id, report->'detection' AS body
        FROM review_snapshots
        WHERE organization_id=:org AND dataset_id=:dataset
          AND report->>'format'='detection-v1'
    """),
        dict(org=org, dataset=dataset),
    ).one_or_none()
    if result is None:
        raise HTTPException(404, "Review unavailable")
    body = dict(result.body)
    if filters.ref:
        hits = [e for e in body["evidence"] if e["ref"] == filters.ref]
        if len(hits) != 1:
            raise HTTPException(404, "Evidence unavailable")
        body = {"evidence": hits, "count": 1}
    elif filters.q:
        needle = filters.q.strip().casefold()
        matches = [
            e
            for e in body["evidence"]
            if needle
            in " ".join((e["ref"], e["kind"], e["source"], e.get("outcome", ""))).casefold()
        ]
        body = {"evidence": matches, "count": len(matches)}
    audit(conn, org, user, dataset, "detection_read", result.analysis_id)
    conn.commit()
    return body
