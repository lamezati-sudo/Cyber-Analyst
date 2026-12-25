"""Combine independent, scoped observation links into an evidence-limited assessment."""

from collections import defaultdict
from collections.abc import Iterable
from dataclasses import asdict
from datetime import datetime, timedelta
from typing import Any

from app.links import RULE, Event, Policy, match, shift, visible

NEXT = {
    "conflicting_mapping": "Request authoritative gateway history resolving the conflicting mappings.",
    "awaiting_operation": "Request gateway and SDK records for the counted request.",
    "awaiting_trace": "Obtain the trusted edge mapping and application attempt.",
    "matched_success": "Review the authorization decision and response or egress evidence.",
    "request_id_mismatch": "Find an SDK attempt for the cloud request ID and review this read separately.",
    "blocked_at_edge": "Check independent workload activity for the same interval.",
    "matched_denial": "Review the application authorization decision for the denied operation.",
    "conflicting_candidates": "Reconcile conflicting identifiers with the original gateway, deployment and service records.",
    "missing_operation": "Obtain the service record for the observed SDK attempt and verify collection scope.",
    "unconfirmed_outcome": "Obtain the service response for the linked request to establish its outcome.",
    "missing_edge": "Request the final firewall disposition and host-generated request identifier.",
    "context_mismatch": "Verify workload identity, resource scope and clock alignment using the original records.",
    "outside_route_policy": "Verify the permitted action and resource for this route.",
}
LIMITS = [
    "Observed counts cover visible records only. Collection completeness is unverified.",
    "No response or egress evidence establishes client delivery, transfer size or theft.",
    "A rule match or advisory cannot establish exploitation, intent or operator identity.",
]


def evaluate(events: Iterable[Event], policy: Policy, cutoff: datetime) -> dict[str, Any]:
    rows = visible(events, cutoff)
    by_ref = {r.ref: r for r in rows}
    if len(by_ref) != len(rows):
        raise ValueError("Duplicate scoped source identity")
    groups: dict[str, list[Event]] = defaultdict(list)
    for row in rows:
        groups[row.source].append(row)
    links = match(rows, policy)
    resolved = {(link.kind, link.origin): link for link in links if link.status == "supported"}
    claims: dict[str, set[str]] = defaultdict(set)
    counts = {
        "observed_attempts": 0,
        "successful_reads": 0,
        "denied_attempts": 0,
        "unknown_results": 0,
        "failed_attempts": 0,
        "distinct_successful_objects": 0,
        "linked_attempts": 0,
        "linked_reads": 0,
        "escalations": 0,
    }
    alerts = []
    for row in groups["deployment"]:
        claims["deployment_recorded"].add(row.ref)
    for row in groups["inventory"]:
        if row.value("status") == "under_review":
            claims["advisory_under_review"].add(row.ref)
    for row in groups["source_alert"]:
        alerts.append({"evidence": row.ref, "severity": row.value("severity")})
    clouds = [r for r in groups["cloudtrail"] if r.value("action") == "GetObject"]
    objects = set()
    for row in clouds:
        counts["observed_attempts"] += 1
        outcome = row.value("outcome")
        if outcome == "success":
            counts["successful_reads"] += 1
            claims["cloud_read"].add(row.ref)
            if row.value("bucket") and row.value("key"):
                objects.add((row.value("bucket"), row.value("key")))
        elif outcome == "denied":
            counts["denied_attempts"] += 1
            claims["cloud_denied"].add(row.ref)
        else:
            counts["failed_attempts" if outcome == "failed" else "unknown_results"] += 1
    counts["distinct_successful_objects"] = len(objects)

    edges = [
        r
        for r in groups["waf"]
        if r.value("service") == policy.service and r.value("environment") == policy.environment
    ]
    allowed = []
    gateways = {}
    for edge in edges:
        decision = edge.value("decision")
        if decision == "BLOCK":
            claims["edge_blocked"].add(edge.ref)
        elif decision == "ALLOW":
            allowed.append(edge)
            claims["edge_allowed"].add(edge.ref)
            mapping = resolved.get(("edge_gateway", edge.ref))
            if mapping and mapping.candidate:
                gateways[mapping.candidate] = mapping

    handled = set()
    paths: dict[str, dict[str, list[str]]] = defaultdict(dict)
    traced = set()
    mismatch = set()
    for app in groups["application"]:
        gateway = resolved.get(("application_gateway", app.ref))
        if gateway:
            paths["app_handled"][app.ref] = list(gateway.evidence)
            claims["app_handled"].update(gateway.evidence)
        if not gateway or gateway.candidate not in gateways:
            continue
        edge_link = gateways[gateway.candidate]
        edge = by_ref[edge_link.origin]
        if app.value("route") and app.value("route") != edge.value("route"):
            mismatch.add(app.ref)
            continue
        path = set(gateway.evidence + edge_link.evidence)
        handled.add(app.ref)
        operation = resolved.get(("sdk_s3", app.ref))
        if not operation or not operation.candidate:
            continue
        cloud = by_ref[operation.candidate]
        path.update(operation.evidence)
        traced.add(cloud.ref)
        counts["linked_attempts"] += 1
        if cloud.value("outcome") == "success":
            counts["linked_reads"] += 1
            paths["web_read_linked"][cloud.ref] = sorted(path)
            claims["web_read_linked"].update(path)
            if (edge.value("route"), cloud.value("bucket"), cloud.value("action")) == (
                policy.route,
                policy.bucket,
                policy.action,
            ):
                claims["escalate_linked_read"].update(path)
                counts["escalations"] += 1
        elif cloud.value("outcome") == "denied":
            paths["web_attempt_denied"][cloud.ref] = sorted(path)
            claims["web_attempt_denied"].update(path)

    conflicts = sorted(
        {ref for link in links if link.status == "conflicted" for ref in link.evidence}
    )
    for link in links:
        if link.kind == "edge_gateway" and link.status == "conflicted" and link.candidate:
            paths["conflict_visible"].setdefault(link.origin, []).append(link.candidate)
            claims["conflict_visible"].update(link.evidence)
    rejected = [
        link
        for link in links
        if link.kind == "sdk_s3"
        and link.origin in handled
        and link.candidate
        and link.status == "unresolved"
    ]
    wrong_id = [
        link
        for link in rejected
        if link.reasons == ("service_request_id_mismatch",)
        and by_ref[link.origin].value("sdk_request_id")
        and link.candidate
        and by_ref[link.candidate].value("request_id")
    ]
    for link in wrong_id:
        if (
            link.candidate
            and link.candidate not in traced
            and ("sdk_s3", link.origin) not in resolved
        ):
            claims["unmatched_cloud_operation"].update(link.evidence)
    has_cloud = any(r.value("bucket") == policy.bucket for r in clouds)
    if counts["escalations"]:
        reason = "matched_success"
    elif counts["linked_reads"]:
        reason = "outside_route_policy"
    elif "web_attempt_denied" in claims:
        reason = "matched_denial"
    elif traced:
        reason = "unconfirmed_outcome"
    elif not allowed:
        reason = "blocked_at_edge" if "edge_blocked" in claims else "missing_edge"
    elif "conflict_visible" in paths:
        reason = "conflicting_mapping"
    elif conflicts:
        reason = "conflicting_candidates"
    elif "unmatched_cloud_operation" in claims:
        reason = "request_id_mismatch"
    elif rejected or mismatch:
        reason = "context_mismatch"
    elif handled:
        reason = "missing_operation"
    else:
        reason = "awaiting_trace" if has_cloud else "awaiting_operation"
    status = "supported" if traced else "conflicted" if conflicts else "unresolved"
    if reason in {"awaiting_operation", "awaiting_trace", "missing_operation", "context_mismatch"}:
        claims["link_unresolved"].update(r.ref for r in allowed)
    decision = "Escalate for review" if counts["escalations"] else "No route escalation"
    explanation = f"{policy.route} should never invoke {policy.action} on {policy.bucket}. "
    if counts["escalations"]:
        explanation += "A supported request path reached a successful operation."
    elif "web_attempt_denied" in claims:
        explanation += "The linked attempt was denied."
    else:
        explanation += "No successful unexpected operation is attributed to this route."
    pivot = min((r.time for r in (allowed or edges or clouds)), default=cutoff)
    span = timedelta(seconds=policy.seconds)
    return dict(
        as_of=cutoff.isoformat(),
        rule_version=RULE,
        reason=reason,
        status=status,
        decision=decision,
        explanation=explanation,
        counts=counts,
        source_alerts=alerts,
        claims={k: sorted(v) for k, v in sorted(claims.items())},
        paths=dict(paths),
        conflicts=conflicts,
        route_mismatches=sorted(mismatch),
        evidence=[
            dict(
                ref=r.ref,
                source=r.source,
                source_id=r.identifier,
                time=r.time.isoformat(),
                available_at=r.available.isoformat(),
                parser=r.parser,
                mapping={
                    k: r.value(k) for k in ("edge_id", "interaction_id", "supersedes") if r.value(k)
                }
                if r.source == "gateway"
                else None,
                warnings=r.data.get("_warnings", []),
                outcome=r.value("outcome") or r.value("decision") or None,
                rule_actions=r.data.get("rule_actions", []),
            )
            for r in rows
        ],
        links=[
            {
                **asdict(link),
                "valid_from": link.valid_from.isoformat(),
                "valid_to": link.valid_to.isoformat(),
            }
            for link in links
        ],
        limits=list(LIMITS),
        next_record=NEXT[reason],
        window=[shift(pivot, -span).isoformat(), shift(pivot, span).isoformat()],
    )
