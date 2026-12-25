"""Frozen table definitions for revisions 002 and 003. Evolve via new migrations."""

import uuid

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.schema import SchemaItem

from app.database import metadata as metadata

SCOPE = ("organization_id", "dataset_id")
TS = sa.DateTime(timezone=True)


def scoped() -> tuple[sa.Column[uuid.UUID], sa.Column[uuid.UUID]]:
    return sa.Column("organization_id", UUID, primary_key=True), sa.Column(
        "dataset_id", UUID, primary_key=True
    )


def reference(column: str, target: str) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint([*SCOPE, column], [f"{target}.{key}" for key in (*SCOPE, "id")])


runs = sa.Table(
    "import_runs",
    metadata,
    *scoped(),
    sa.Column("id", UUID, primary_key=True),
    sa.ForeignKeyConstraint(SCOPE, ["datasets.organization_id", "datasets.id"]),
    sa.Column("actor", sa.ForeignKey("users.id"), nullable=False),
    sa.Column("manifest", sa.LargeBinary, nullable=False),
    sa.Column("manifest_digest", sa.String(64), nullable=False),
    sa.Column("parser_version", sa.String(32), nullable=False),
    sa.Column("total", sa.Integer, nullable=False),
    sa.Column("issues", JSONB, nullable=False, server_default="[]"),
    *(
        sa.Column(k, sa.Integer, nullable=False, server_default="0")
        for k in ("checkpoint", "accepted", "rejected", "duplicate", "conflicting")
    ),
    sa.Column("started_at", TS, nullable=False, server_default=sa.func.now()),
    sa.Column("finished_at", TS),
    sa.CheckConstraint(
        "checkpoint = accepted + rejected + duplicate + conflicting AND checkpoint BETWEEN 0 AND total"
    ),
    sa.CheckConstraint("(finished_at IS NULL) = (checkpoint < total)"),
)
sa.Index(
    "uq_active_import",
    *[runs.c[k] for k in SCOPE],
    unique=True,
    postgresql_where=runs.c.finished_at.is_(None),
)


def raw_table(name: str, *extras: SchemaItem) -> sa.Table:
    return sa.Table(
        name,
        metadata,
        *scoped(),
        sa.Column("id", UUID, primary_key=True),
        sa.Column("run_id", UUID, nullable=False),
        reference("run_id", "import_runs"),
        sa.Column("line", sa.Integer, nullable=False),
        sa.Column("digest", sa.String(64), nullable=False),
        sa.Column("content", sa.LargeBinary, nullable=False),
        sa.Column("ingested_at", TS, nullable=False, server_default=sa.func.clock_timestamp()),
        *extras,
    )


events = raw_table(
    "source_events",
    sa.Column("source", sa.String(32), nullable=False),
    sa.Column("producer", sa.String(64), nullable=False),
    sa.Column("source_event_id", sa.String(64), nullable=False),
    sa.UniqueConstraint(*SCOPE, "producer", "source_event_id"),
)
quarantine = raw_table(
    "quarantine",
    sa.Column("reason", sa.String(128), nullable=False),
    sa.Column("original_id", UUID),
    reference("original_id", "source_events"),
)
normalized = sa.Table(
    "normalized_events",
    metadata,
    *scoped(),
    sa.Column("raw_id", UUID, primary_key=True),
    reference("raw_id", "source_events"),
    sa.Column("parser_version", sa.String(32), primary_key=True),
    sa.Column("normalization_version", sa.String(32), nullable=False),
    sa.Column("event_time", TS, nullable=False),
    sa.Column("available_at", TS, nullable=False),
    sa.Column("original_time", sa.String(40), nullable=False),
    sa.Column("original_availability", sa.String(40), nullable=False),
    sa.Column("category", sa.String(32), nullable=False),
    sa.Column("action", sa.String(80), nullable=False),
    sa.Column("outcome", sa.String(32)),
    sa.Column("resource_id", sa.Text),
    sa.Column("correlation_ids", JSONB, nullable=False),
    sa.Column("source_fields", JSONB, nullable=False),
    sa.CheckConstraint("available_at >= event_time"),
)
for field in ("event_time", "available_at", "resource_id"):
    sa.Index(
        "ix_scoped_" + field,
        normalized.c.organization_id,
        normalized.c.dataset_id,
        normalized.c[field],
    )
sa.Index("ix_correlation_ids", normalized.c.correlation_ids, postgresql_using="gin")
coverage = sa.Table(
    "coverage_intervals",
    metadata,
    *scoped(),
    sa.Column("run_id", UUID, nullable=False),
    reference("run_id", "import_runs"),
    sa.Column("source", sa.String(32), primary_key=True),
    sa.Column("bucket", sa.String(64), primary_key=True),
    sa.Column("start_at", TS, primary_key=True),
    sa.Column("end_at", TS, primary_key=True),
    sa.Column("status", sa.String(16), primary_key=True),
    sa.CheckConstraint("start_at < end_at"),
)
deployments = sa.Table(
    "deployments",
    metadata,
    *scoped(),
    sa.Column("raw_id", UUID, primary_key=True),
    sa.Column("parser_version", sa.String(32), primary_key=True),
    sa.ForeignKeyConstraint(
        [*SCOPE, "raw_id", "parser_version"],
        [f"normalized_events.{k}" for k in (*SCOPE, "raw_id", "parser_version")],
    ),
    sa.Column("service", sa.String(64), nullable=False),
    sa.Column("environment", sa.String(64), nullable=False),
    sa.Column("build", sa.String(64), nullable=False),
    sa.Column("digest", sa.String(64), nullable=False),
    sa.Column("valid_from", TS, nullable=False),
    sa.Column("valid_to", TS),
    sa.CheckConstraint("valid_from < valid_to"),
)
