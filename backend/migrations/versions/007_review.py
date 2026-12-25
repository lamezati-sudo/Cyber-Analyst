"""Read models for the investigation API. The API role has no base evidence grants."""

from alembic import op

from app.storage_v5 import published

revision = "007"
down_revision = "006"


def upgrade() -> None:
    published.create(op.get_bind())
    # Earlier releases only prove publication for snapshots cited by a queue entry.
    op.execute("""
        INSERT INTO published_decisions (organization_id,dataset_id,analysis_id,published_at)
        SELECT u.organization_id,u.dataset_id,u.analysis_id,min(a.created_at)
        FROM queue_updates u JOIN decision_audit a ON a.organization_id=u.organization_id
          AND a.dataset_id=u.dataset_id AND a.analysis_id=u.analysis_id AND a.id=u.audit_id
        GROUP BY u.organization_id,u.dataset_id,u.analysis_id
    """)
    op.execute("""
        CREATE VIEW review_snapshots AS
        SELECT p.organization_id,p.dataset_id,p.analysis_id,p.published_at,a.cutoff,
               s.report - 'work' - 'paths' AS report
        FROM published_decisions p
        JOIN analyses a ON a.organization_id=p.organization_id AND a.dataset_id=p.dataset_id AND a.id=p.analysis_id
        JOIN decision_snapshots s ON s.organization_id=p.organization_id AND s.dataset_id=p.dataset_id AND s.analysis_id=p.analysis_id
    """)
    op.execute("""
        CREATE VIEW review_queue AS
        SELECT u.organization_id,u.dataset_id,u.case_id,u.sequence,u.rule,u.version,u.analysis_id,
          u.cutoff,d.created_at AS updated_at,first_entry.cutoff AS first_at,
          u.state->>'priority' AS priority,u.state->>'disposition' AS disposition,
          coalesce(u.state->>'service',a.policy->>'service') AS service,
          coalesce(u.state->'alerts'->>0,u.state->>'subject') AS origin,
          u.state->'evidence' AS refs, s.report->'claims' AS claims,
          old.report->'claims' AS prior_claims, s.report->>'reason' AS reason,
          s.report->>'rule_version' AS rule_version
        FROM queue_updates u
        JOIN decision_audit d ON d.organization_id=u.organization_id AND d.dataset_id=u.dataset_id
          AND d.analysis_id=u.analysis_id AND d.id=u.audit_id
        JOIN analyses a ON a.organization_id=u.organization_id AND a.dataset_id=u.dataset_id AND a.id=u.analysis_id
        JOIN decision_snapshots s ON s.organization_id=u.organization_id AND s.dataset_id=u.dataset_id AND s.analysis_id=u.analysis_id
        JOIN queue_updates first_entry ON first_entry.organization_id=u.organization_id AND first_entry.dataset_id=u.dataset_id
          AND first_entry.case_id=u.case_id AND first_entry.sequence=1
        LEFT JOIN queue_updates prior ON prior.organization_id=u.organization_id AND prior.dataset_id=u.dataset_id
          AND prior.case_id=u.case_id AND prior.sequence=u.sequence-1
        LEFT JOIN decision_snapshots old ON old.organization_id=u.organization_id AND old.dataset_id=u.dataset_id AND old.analysis_id=prior.analysis_id
    """)
    op.execute("""
        CREATE VIEW review_runs AS
        SELECT organization_id,dataset_id,id,started_at,finished_at,checkpoint,rejected,conflicting,
               parser_version,convert_from(manifest,'UTF8')::jsonb->'coverage' AS intervals
        FROM import_runs
    """)
    op.execute("""
        CREATE VIEW review_inputs AS
        SELECT e.organization_id,e.dataset_id,e.source,e.ingested_at,n.available_at,n.event_time
        FROM source_events e
        JOIN import_runs r ON r.organization_id=e.organization_id AND r.dataset_id=e.dataset_id AND r.id=e.run_id
        JOIN normalized_events n ON n.organization_id=e.organization_id AND n.dataset_id=e.dataset_id
          AND n.raw_id=e.id AND n.parser_version=r.parser_version
    """)


def downgrade() -> None:
    for name in ("review_inputs", "review_runs", "review_queue", "review_snapshots"):
        op.execute("DROP VIEW " + name)
    published.drop(op.get_bind())
