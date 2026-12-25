"""Immutable operator policy shipped with migration 006. No grading keys."""

from typing import Any

VERSION = "triage-1"
# Policies apply to the two synthetic workspaces only. Their memberships
# remain independent. An export grant in one has no effect on the other.
WORKSPACES = ("NovaBank Lab", "Harbor Lab")
RULES: dict[str, dict[str, Any]] = {
    "source_alert": dict(
        inputs=["producer", "vendor_alert_id", "severity", "resource", "service"],
        exclusions=["Unrelated activity cannot share a case by time or resource alone."],
        priority="source",
        configuration={
            "severities": ["informational", "low", "medium", "high", "critical"],
            "approvals": [
                dict(
                    organization="NovaBank Lab",
                    ticket="LAB-421",
                    owner="reporting",
                    account="demo-01",
                    region="us-east-1",
                    role="export-worker",
                    action="GetObject",
                    bucket="statements",
                    key="exports/monthly.pdf",
                    service="portal",
                    environment="lab",
                    start="2027-01-04T10:00:00Z",
                    end="2027-01-04T10:05:00Z",
                )
            ],
        },
        tests=["test_independent_alerts", "test_approval_scope", "test_overlap"],
    ),
    "route_read": dict(
        inputs=["edge_gateway", "application_gateway", "sdk_s3", "route_policy"],
        exclusions=["No escalation without a complete unexpected successful path."],
        priority="high",
        configuration={"on_loss": "review_attribution"},
        tests=["test_route_withdrawal", "test_end_to_end"],
    ),
    "exposure": dict(
        inputs=["advisory", "digest", "deployment", "service", "environment", "event_time"],
        exclusions=[
            "A retired digest cannot identify the serving build.",
            "An advisory cannot prove exploitation.",
        ],
        priority="low",
        configuration={"status": "under_review"},
        tests=["test_retired_build", "test_exposure_only"],
    ),
    "collection": dict(
        inputs=["source", "scope", "action", "start", "end", "available_at", "status"],
        exclusions=["Missing or conflicting selector history cannot prove absence."],
        priority="medium",
        configuration={"source": "cloudtrail", "action": "GetObject"},
        tests=["test_selector_scope", "test_unknown_coverage"],
    ),
}
