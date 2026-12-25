"""Revision 004. Append-only investigation snapshots and scoped evidence graph."""

import sqlalchemy as sa
from sqlalchemy.dialects.postgresql import JSONB, UUID
from sqlalchemy.schema import SchemaItem

from app.storage_v1 import SCOPE, TS, scoped
from app.storage_v1 import metadata as metadata

SNAPSHOT = (*SCOPE, "analysis_id")


def fk(local: tuple[str, ...], table: str, remote: tuple[str, ...]) -> sa.ForeignKeyConstraint:
    return sa.ForeignKeyConstraint(local, [f"{table}.{name}" for name in remote])


analyses = sa.Table(
    "analyses",
    metadata,
    *scoped(),
    sa.Column("id", UUID, primary_key=True),
    fk(SCOPE, "datasets", ("organization_id", "id")),
    sa.Column("cutoff", TS, nullable=False),
    sa.Column("rule_version", sa.String(32), nullable=False),
    sa.Column("policy", JSONB, nullable=False),
    sa.Column("input_digest", sa.String(64), nullable=False),
    sa.Column("created_at", TS, nullable=False, server_default=sa.func.now()),
)
sa.Index("ix_analysis_asof", analyses.c.organization_id, analyses.c.dataset_id, analyses.c.cutoff)


def snapshot_table(name: str, *items: SchemaItem) -> sa.Table:
    return sa.Table(
        name,
        metadata,
        *scoped(),
        sa.Column("analysis_id", UUID, primary_key=True),
        fk(SNAPSHOT, "analyses", (*SCOPE, "id")),
        *items,
    )


entities = snapshot_table(
    "entities",
    sa.Column("id", UUID, primary_key=True),
    sa.Column("kind", sa.String(32), nullable=False),
    sa.Column("identifier", sa.Text, nullable=False),
    sa.UniqueConstraint(*SNAPSHOT, "kind", "identifier"),
)
sa.Index(
    "ix_scoped_identifier",
    entities.c.organization_id,
    entities.c.dataset_id,
    entities.c.kind,
    entities.c.identifier,
)
observations = snapshot_table(
    "observations",
    sa.Column("raw_id", UUID, primary_key=True),
    sa.Column("parser_version", sa.String(32), nullable=False),
    fk(
        (*SCOPE, "raw_id", "parser_version"),
        "normalized_events",
        (*SCOPE, "raw_id", "parser_version"),
    ),
    sa.Column("entity_id", UUID, nullable=False),
    fk((*SNAPSHOT, "entity_id"), "entities", (*SNAPSHOT, "id")),
    sa.Column("event_time", TS, nullable=False),
    sa.Column("available_at", TS, nullable=False),
    sa.Column("valid_from", TS, nullable=False),
    sa.Column("valid_to", TS),
    sa.CheckConstraint("valid_to IS NULL OR valid_from < valid_to"),
)
sa.Index(
    "ix_entity_at",
    observations.c.organization_id,
    observations.c.dataset_id,
    observations.c.entity_id,
    observations.c.event_time,
    observations.c.available_at,
)
relationships = snapshot_table(
    "relationships",
    sa.Column("id", UUID, primary_key=True),
    sa.Column("kind", sa.String(32), nullable=False),
    sa.Column("origin", UUID, nullable=False),
    sa.Column("candidate", UUID),
    fk((*SNAPSHOT, "origin"), "observations", (*SNAPSHOT, "raw_id")),
    fk((*SNAPSHOT, "candidate"), "observations", (*SNAPSHOT, "raw_id")),
    sa.Column("status", sa.String(16), nullable=False),
    sa.Column("confidence", sa.String(16), nullable=False),
    sa.Column("rule_version", sa.String(32), nullable=False),
    sa.Column("matched", JSONB, nullable=False),
    sa.Column("reasons", JSONB, nullable=False),
    sa.Column("valid_from", TS, nullable=False),
    sa.Column("valid_to", TS, nullable=False),
    sa.CheckConstraint("valid_from < valid_to"),
)
references = snapshot_table(
    "evidence_references",
    sa.Column("relationship_id", UUID, primary_key=True),
    sa.Column("raw_id", UUID, primary_key=True),
    fk((*SNAPSHOT, "relationship_id"), "relationships", (*SNAPSHOT, "id")),
    fk((*SNAPSHOT, "raw_id"), "observations", (*SNAPSHOT, "raw_id")),
)
