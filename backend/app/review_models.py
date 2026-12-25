"""Closed API contracts. Keep nullable fields present on the wire."""

from typing import Literal
from uuid import UUID

from pydantic import AwareDatetime, BaseModel, ConfigDict, Field

Source = Literal[
    "application",
    "cloudtrail",
    "deployment",
    "gateway",
    "inventory",
    "source_alert",
    "s3_management",
    "waf",
]
Reason = Literal[
    "awaiting_operation",
    "awaiting_trace",
    "matched_success",
    "request_id_mismatch",
    "blocked_at_edge",
    "matched_denial",
    "conflicting_candidates",
    "conflicting_mapping",
    "missing_operation",
    "unconfirmed_outcome",
    "missing_edge",
    "context_mismatch",
    "outside_route_policy",
    "behavioral_alert",
    "cloud_first",
    "approved_export",
    "retired_build",
    "unverified_coverage",
    "exposure_review",
]
Priority = Literal["informational", "low", "medium", "high", "critical"]
Order = Literal["event", "arrival"]


class Contract(BaseModel):
    model_config = ConfigDict(extra="forbid")


class PageQuery(Contract):
    limit: int = Field(default=25, ge=1, le=100)
    cursor: str | None = Field(default=None, min_length=1, max_length=1024)


class SnapshotQuery(Contract):
    as_of: str | None = Field(default=None, max_length=40)
    analysis_id: UUID | None = None


class TimelineQuery(PageQuery, SnapshotQuery):
    order: Order = "event"
    source: Source | None = None
    start: str | None = Field(default=None, max_length=40)
    end: str | None = Field(default=None, max_length=40)


class Page(Contract):
    schema_version: Literal["review-v1"] = "review-v1"
    next_cursor: str | None


class QueueEntry(Contract):
    case_id: UUID
    dataset_id: UUID
    analysis_id: UUID
    service: str
    rule: Literal["route_read", "source_alert", "collection", "exposure"]
    rule_version: str
    catalog_version: str
    priority: Priority
    disposition: Literal[
        "review_approval",
        "investigate",
        "escalate",
        "review_attribution",
        "verify_coverage",
        "operation_observed",
        "selector_verified",
        "exposure_review",
        "retired_build",
    ]
    reason: Reason
    first_signal: Literal["web", "runtime", "cloud", "package", "application"]
    first_at: AwareDatetime
    as_of: AwareDatetime
    updated_at: AwareDatetime
    changed_claims: list[str]
    sequence: int


class QueuePage(Page):
    items: list[QueueEntry]


class Interval(Contract):
    source: Source
    resource: str
    action: str | None
    start: AwareDatetime
    end: AwareDatetime
    status: str
    available_at: AwareDatetime | None


class SourceHealth(Contract):
    # Lab archives publish counts only. These feeds are not web case evidence.
    source: (
        Source
        | Literal["cloud", "signins", "directory", "mapping", "resolution", "bucket", "trust"]
        | Literal["conn", "dns", "dhcp", "sysmon", "sensor"]
    )
    accepted: int
    last_accepted_at: AwareDatetime | None
    last_available_at: AwareDatetime | None
    lag_seconds: float | None
    coverage: list[Interval]


class Delivery(Contract):
    dataset_id: UUID
    run_id: UUID
    parser_version: str
    status: Literal["complete", "partial", "incomplete"]
    rejected: int
    conflicting: int
    checkpoint: int
    last_successful_checkpoint: int | None
    last_success_at: AwareDatetime | None
    sources: list[SourceHealth]


class SourcePage(Page):
    items: list[Delivery]


class Observation(Contract):
    ref: str
    raw_reference: UUID
    source: Source
    source_id: str
    time: AwareDatetime
    available_at: AwareDatetime
    parser: str
    outcome: str | None
    mapping: dict[str, str] | None
    warnings: list[str]
    rule_actions: list[str]


class Link(Contract):
    kind: str
    origin: str
    candidate: str | None
    matched: list[str]
    reasons: list[str]
    evidence: list[str]
    valid_from: AwareDatetime
    valid_to: AwareDatetime
    status: str
    confidence: str
    rule_version: str


class Coverage(Contract):
    source: Source
    resource: str
    action: str
    start: AwareDatetime
    end: AwareDatetime
    status: Literal["unknown", "covered", "conflicting"]
    attempt: str


class Alert(Contract):
    evidence: str
    severity: Priority


class Decision(Contract):
    schema_version: Literal["review-v1"] = "review-v1"
    case_id: UUID
    dataset_id: UUID
    analysis_id: UUID
    as_of: AwareDatetime
    decision: str
    explanation: str
    reason: Reason
    status: str
    next_record: str
    window: list[AwareDatetime]
    policy_version: str
    rule_version: str
    catalog_version: str
    clock_tolerance_seconds: int
    counts: dict[str, int]
    claims: dict[str, list[str]]
    conflicts: list[str]
    route_mismatches: list[str]
    source_alerts: list[Alert]
    evidence: list[Observation]
    links: list[Link]
    coverage: list[Coverage]
    selectors: list[dict[str, str]]
    limits: list[str]


class TimelinePage(Page):
    case_id: UUID
    analysis_id: UUID
    as_of: AwareDatetime
    order: Order
    start: AwareDatetime
    end: AwareDatetime
    items: list[Observation]
