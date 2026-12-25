"""Cited notes, archived handoffs and a separate access log."""

from alembic import op

from app.storage_v6 import access, notes, reports

revision = "009"
down_revision = "008"


def upgrade() -> None:
    for table in (notes, reports, access):
        table.create(op.get_bind())
    # The first reference identifies an equality group within one decision.
    # No key, bucket name or deterministic hash of a key leaves this view.
    op.execute("""
        CREATE VIEW review_objects AS
        SELECT o.organization_id,o.dataset_id,o.analysis_id,o.raw_id,
          min(o.raw_id::text) OVER (PARTITION BY o.organization_id,o.dataset_id,o.analysis_id,
             n.source_fields->>'bucket', n.source_fields->>'key') AS representative
        FROM observations o JOIN published_decisions p USING(organization_id,dataset_id,analysis_id)
        JOIN normalized_events n USING(organization_id,dataset_id,raw_id,parser_version)
        JOIN source_events e ON e.organization_id=o.organization_id AND e.dataset_id=o.dataset_id AND e.id=o.raw_id
        WHERE e.source='cloudtrail' AND n.source_fields->>'action'='GetObject'
          AND coalesce(n.source_fields->>'bucket','')<>'' AND coalesce(n.source_fields->>'key','')<>''
    """)


def downgrade() -> None:
    op.execute("DROP VIEW review_objects")
    for table in (access, reports, notes):
        table.drop(op.get_bind())
