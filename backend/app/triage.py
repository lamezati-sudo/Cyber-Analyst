"""Pure decisions over the observations and selector history visible at one cutoff."""

import json
from collections import defaultdict
from datetime import datetime, timedelta
from typing import Any

from app.bundle import instant
from app.catalog_v1 import RULES, VERSION
from app.links import Event, Policy, shift

Doc = dict[str, Any]
NEXT = {
    "behavioral_alert": "Request workload identity and operation trace.",
    "cloud_first": "Request workload and access records for the cloud event.",
    "approved_export": "Check ticket scope, owner and validity for the observed resource.",
    "retired_build": "Request current deployment digest and vendor assessment.",
    "unverified_coverage": "Request selector history and delivery health for this bucket and interval.",
    "exposure_review": "Verify the deployed artifact and vendor assessment.",
}


def coverage_at(
    declarations: list[Doc],
    source: str,
    resource: str,
    action: str,
    start: datetime,
    end: datetime,
    cutoff: datetime,
) -> Doc:
    """Require complete half-open coverage. Disagreeing overlaps fail closed."""
    spans = [
        (max(start, instant(d["start"])), min(end, instant(d["end"])), d["status"])
        for d in declarations
        if (d["source"], d["bucket"], d["action"]) == (source, resource, action)
        and instant(d["available_at"]) <= cutoff
        and instant(d["start"]) < end
        and instant(d["end"]) > start
    ]
    boundaries = sorted({start, end} | {t for a, b, _ in spans for t in (a, b)})
    status = "covered" if start < end and end <= cutoff else "unknown"
    for left, right in zip(boundaries, boundaries[1:], strict=False):
        states = {s for a, b, s in spans if a <= left and right <= b}
        if len(states) > 1:
            status = "conflicting"
            break
        if states != {"covered"}:
            status = "unknown"
    return dict(
        source=source,
        resource=resource,
        action=action,
        start=start.isoformat(),
        end=end.isoformat(),
        status=status,
    )


def approval(
    alert: Event, clouds: list[Event], workspace: str, policy: Policy
) -> tuple[Doc, Event] | None:
    if alert.producer != "cloud-alert-lab" or not alert.value("request_id"):
        return None
    candidates = [
        row
        for row in clouds
        if all(
            alert.value(k) and alert.value(k) == row.value(k)
            for k in ("request_id", "account", "region")
        )
    ]
    if len(candidates) != 1:
        return None
    cloud = candidates[0]
    if cloud.value("outcome") != "success" or abs(alert.time - cloud.time) > timedelta(
        seconds=policy.seconds
    ):
        return None
    for grant in RULES["source_alert"]["configuration"]["approvals"]:
        if (
            grant["organization"] == workspace
            and grant["owner"]
            and grant["ticket"]
            and grant["service"] == policy.service == alert.value("service")
            and grant["environment"] == policy.environment == alert.value("environment")
            and grant["bucket"] == alert.value("resource")
            and all(
                grant[k] == cloud.value(k)
                for k in ("account", "region", "role", "action", "bucket", "key")
            )
            and all(
                instant(grant["start"]) <= r.time < instant(grant["end"]) for r in (alert, cloud)
            )
        ):
            return dict(grant), cloud
    return None


def exposure(row: Event, deployments: list[Event], edges: list[Event]) -> tuple[str, list[str]]:
    refs = {row.ref}
    retired = True
    for edge in edges:
        live = []
        prior = []
        for deployment in deployments:
            start, end = deployment.bounds()
            if start <= edge.time and (end is None or edge.time < end):
                live.append(deployment)
            if end and end <= edge.time and deployment.value("digest") == row.value("digest"):
                prior.append(deployment)
        if not prior or len(live) != 1 or live[0].value("digest") == row.value("digest"):
            retired = False
        else:
            refs.update([edge.ref, live[0].ref, *(r.ref for r in prior)])
    if edges and retired:
        return "retired_build", sorted(refs)
    return "exposure_review", [row.ref]


def assess(
    report: Doc,
    rows: list[Event],
    policy: Policy,
    cutoff: datetime,
    workspace: str,
    declarations: list[Doc],
) -> None:
    """A route assessment, independent alert and inventory review can coexist."""
    claims = report["claims"]
    work: list[Doc] = []
    report.update(catalog_version=VERSION, work=work, selectors=declarations, coverage=[])
    clouds = [r for r in rows if r.source == "cloudtrail"]
    scoped = [
        r
        for r in rows
        if r.value("service") == policy.service and r.value("environment") == policy.environment
    ]
    deployments = [r for r in scoped if r.source == "deployment"]
    edges = [r for r in scoped if r.source == "waf"]
    apps = [r for r in scoped if r.source == "application"]
    reason = ""
    decision = ""

    def enqueue(rule: str, subject: str, refs: list[str], disposition: str, **context: Any) -> None:
        work.append(
            dict(
                rule=rule,
                subject=subject,
                evidence=sorted(set(refs)),
                disposition=disposition,
                priority=RULES[rule]["priority"],
                **context,
            )
        )

    for subject, path in report["paths"].get("web_read_linked", {}).items():
        if set(path) <= set(claims.get("escalate_linked_read", [])):
            enqueue("route_read", subject, path, "escalate")

    for row in rows:
        if (
            row.source != "inventory"
            or row.value("status") != RULES["exposure"]["configuration"]["status"]
        ):
            continue
        finding, refs = exposure(row, deployments, edges)
        enqueue("exposure", row.ref, refs, finding)
        if finding == "retired_build":
            claims["retired_finding_separate"] = sorted(
                set(claims.get("retired_finding_separate", [])) | set(refs)
            )
            if not report["counts"]["linked_attempts"]:
                reason, decision = finding, "Review retired artifact"
        elif not edges and not clouds and not apps:
            reason, decision = finding, "Review exposure"

    # An observed SDK attempt defines the resource and interval to check even
    # when there is no corresponding CloudTrail record.
    for app in apps:
        if app.value("action") != RULES["collection"]["configuration"]["action"]:
            continue
        start = shift(app.time, -timedelta(seconds=policy.seconds))
        end = shift(app.time, timedelta(seconds=policy.seconds, microseconds=1))
        scope = coverage_at(
            declarations, "cloudtrail", app.value("bucket"), app.value("action"), start, end, cutoff
        )
        report["coverage"].append(dict(scope, attempt=app.ref))
        if (
            not any(
                link["kind"] == "sdk_s3"
                and link["origin"] == app.ref
                and link["status"] == "supported"
                for link in report["links"]
            )
            and scope["status"] != "covered"
        ):
            claims.setdefault("object_scope_unknown", []).append(app.ref)
            enqueue("collection", app.ref, [app.ref], "verify_coverage", scope=scope)
            if not edges:
                reason, decision = "unverified_coverage", "Verify collection"
                report["window"] = [scope["start"], scope["end"]]

    grouped: dict[str, list[Event]] = defaultdict(list)
    for alert in rows:
        if alert.source != "source_alert":
            continue
        # Only a shared explicit activity identifier in the same scope joins
        # distinct vendor alerts. Never deduplicate by resource and time.
        key = alert.ref
        if alert.value("activity_id") and alert.value("environment"):
            key = json.dumps(
                [alert.value(k) for k in ("service", "environment", "resource", "activity_id")]
            )
        grouped[key].append(alert)
    ranks = RULES["source_alert"]["configuration"]["severities"]
    for subject, alerts in sorted(grouped.items()):
        refs = [r.ref for r in alerts]
        grants = [approval(a, clouds, workspace, policy) for a in alerts]
        approved = all(grants)
        tickets = [g[0] for g in grants if g]
        evidence = refs + [g[1].ref for g in grants if g]
        enqueue(
            "source_alert",
            subject,
            evidence,
            "review_approval" if approved else "investigate",
            alerts=refs,
            approvals=tickets,
            service=alerts[0].value("service"),
            resource=alerts[0].value("resource"),
        )
        work[-1]["priority"] = max((r.value("severity") for r in alerts), key=ranks.index)
        claims.setdefault("case_opened", []).extend(refs)
        if tickets:
            claims.setdefault("approval_context_retained", []).extend(evidence)
        # Edge records cannot establish the presence of a network sensor.
        if not any(r.source == "network" for r in rows):
            claims.setdefault("coverage_gaps_visible", []).extend(refs)
            claims.setdefault("network_gap_visible", []).extend(refs)
    if grouped:
        if all(w["disposition"] == "review_approval" for w in work if w["rule"] == "source_alert"):
            reason, decision = "approved_export", "Review export approval"
        else:
            first = min(
                (a for group in grouped.values() for a in group), key=lambda r: (r.available, r.ref)
            )
            reason = (
                "cloud_first"
                if first.producer == "cloud-alert-lab"
                and all(first.available < e.available for e in edges)
                else "behavioral_alert"
            )
            decision = "Investigate independent alert"
    if reason and not report["counts"]["escalations"]:
        report.update(reason=reason, decision=decision, next_record=NEXT[reason])
        report["explanation"] = {
            "behavioral_alert": "A source alert requires review independently of any package or web evidence.",
            "cloud_first": "The cloud alert arrived before any edge observation. Network visibility is unverified.",
            "approved_export": "A matching export ticket provides context. The alert remains open for review.",
            "retired_build": "The advisory matches a retired digest. A different artifact was active at request time.",
            "exposure_review": "The advisory warrants exposure review. Exploitation is unverified.",
            "unverified_coverage": "Selector history cannot establish collection for the attempted action, bucket and interval.",
        }[reason]
    for name in claims:
        claims[name] = sorted(set(claims[name]))
