"""Allowlisted evidence, saved claim states and note metadata for published decisions."""

from alembic import op

revision = "008"
down_revision = "007"


def upgrade() -> None:
    op.execute("""
        CREATE VIEW review_evidence AS
        SELECT o.organization_id,o.dataset_id,o.analysis_id,o.raw_id,
          e.producer,e.source_event_id,e.source,e.run_id,e.line,e.ingested_at,e.digest,
          r.manifest_digest,n.parser_version,n.normalization_version,n.original_time,
          n.original_availability,n.event_time,n.available_at,n.category,n.action,n.outcome,
          (SELECT coalesce(jsonb_object_agg(k,v),'{}'::jsonb)
           FROM jsonb_each(n.source_fields) AS f(k,v)
           WHERE k IN ('action','advisory','attempt','build','component','decision','digest',
             'edge_id','environment','event_category','event_version','interaction_id','outcome',
             'region','route','rule_action','rule_actions','service','severity','status',
             'supersedes','valid_from','valid_to')
             OR (e.producer <> 'cloudtrail-s3' AND k IN ('request_id','sdk_request_id','resource','bucket'))
          ) AS fields
        FROM observations o JOIN published_decisions p USING(organization_id,dataset_id,analysis_id)
        JOIN normalized_events n USING(organization_id,dataset_id,raw_id,parser_version)
        JOIN source_events e ON e.organization_id=o.organization_id AND e.dataset_id=o.dataset_id AND e.id=o.raw_id
        JOIN import_runs r ON r.organization_id=e.organization_id AND r.dataset_id=e.dataset_id AND r.id=e.run_id
    """)
    op.execute("""
        CREATE VIEW review_states AS
        SELECT s.organization_id,s.dataset_id,s.analysis_id,s.states,a.cutoff,
               p.published_at,a.rule_version,a.policy AS policy
        FROM decision_snapshots s JOIN published_decisions p USING(organization_id,dataset_id,analysis_id)
        JOIN analyses a ON a.organization_id=s.organization_id AND a.dataset_id=s.dataset_id AND a.id=s.analysis_id
    """)
    op.execute("""
        CREATE VIEW review_note_index AS
        SELECT n.organization_id,n.dataset_id,n.analysis_id,n.author,n.created_at
        FROM analyst_records n JOIN published_decisions p USING(organization_id,dataset_id,analysis_id)
        WHERE n.kind='note'
    """)


def downgrade() -> None:
    for name in ("review_note_index", "review_states", "review_evidence"):
        op.execute("DROP VIEW " + name)
