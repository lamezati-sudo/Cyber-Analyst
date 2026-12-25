"""Pure, time-bounded matching on a single authorized evidence set."""

from collections import Counter, defaultdict
from collections.abc import Iterable
from dataclasses import dataclass, replace
from datetime import UTC, datetime, timedelta
from typing import Any

RULE = "web-cloud-3"
TICK = timedelta(microseconds=1)
FIELDS = ("account", "region", "role", "action", "bucket", "key")
MAX_LINKS = 10000


@dataclass(frozen=True)
class Event:
    producer: str
    identifier: str
    source: str
    time: datetime
    available: datetime
    data: dict[str, Any]
    parser: str

    @property
    def ref(self) -> str:
        return self.producer + "/" + self.identifier

    def value(self, key: str) -> str:
        value = self.data.get(key)
        return value if isinstance(value, str) and value.strip() else ""

    def bounds(self) -> tuple[datetime, datetime | None]:
        if self.source == "deployment":
            end = self.value("valid_to")
            return datetime.fromisoformat(self.data["valid_from"]), datetime.fromisoformat(
                end
            ) if end else None
        end_time = shift(self.time, TICK)
        return self.time, end_time if self.time < end_time else None


@dataclass(frozen=True)
class Policy:
    service: str
    environment: str
    gateways: tuple[str, ...]
    seconds: int
    route: str
    bucket: str
    action: str

    def __post_init__(self) -> None:
        if not 0 <= self.seconds <= 60:
            raise ValueError("Clock tolerance must be between 0 and 60 seconds")


@dataclass(frozen=True)
class Link:
    kind: str
    origin: str
    candidate: str | None
    matched: tuple[str, ...]
    reasons: tuple[str, ...]
    evidence: tuple[str, ...]
    valid_from: datetime
    valid_to: datetime
    status: str = "unresolved"
    confidence: str = "unknown"
    rule_version: str = RULE


def shift(t: datetime, delta: timedelta) -> datetime:
    try:
        return t + delta
    except OverflowError:
        return (datetime.min if delta < timedelta() else datetime.max).replace(tzinfo=UTC)


def visible(rows: Iterable[Event], cutoff: datetime) -> list[Event]:
    return sorted(
        (r for r in rows if r.available <= cutoff and r.time <= cutoff), key=lambda r: r.ref
    )


def active(deployments: Iterable[Event], operation: Event) -> list[Event]:
    result = []
    for d in deployments:
        start, end = d.bounds()
        if (
            start <= operation.time
            and (end is None or operation.time < end)
            and all(
                operation.value(k) and operation.value(k) == d.value(k)
                for k in ("service", "environment", "build")
            )
        ):
            result.append(d)
    return sorted(result, key=lambda d: d.ref)


def compare(
    kind: str, left: Event, right: Event | None, policy: Policy, deployments: tuple[Event, ...] = ()
) -> Link:
    """Validity is the candidate event-time window, inclusive to microsecond precision."""
    skew = timedelta(seconds=policy.seconds)
    start = shift(left.time, -skew)
    end = shift(left.time, skew + TICK)
    checks: dict[str, bool] = {}
    reasons = []
    refs = [left.ref]
    if kind == "edge_gateway":
        if left.value("decision") != "ALLOW":
            reasons.append(
                "blocked_at_edge" if left.value("decision") == "BLOCK" else "missing_allow"
            )
        else:
            checks["final_allow"] = True
    if right is None:
        reasons.append("missing_candidate")
    else:
        refs.append(right.ref)
        checks["clock_tolerance"] = abs(left.time - right.time) <= skew
        if kind == "sdk_s3":
            key = left.value("sdk_request_id")
            checks["service_request_id"] = bool(key and key == right.value("request_id"))
            keys: tuple[str, ...] = FIELDS
        else:
            checks["trusted_gateway"] = right.producer in policy.gateways
            checks["policy_scope"] = (
                left.value("service") == policy.service
                and left.value("environment") == policy.environment
            )
            if kind == "application_gateway":
                keys = ("interaction_id", "service", "environment", "build")
                at_gateway = {d.ref for d in active(deployments, right)}
                valid = [d for d in active(deployments, left) if d.ref in at_gateway]
                if len(valid) == 1:
                    checks["active_deployment"] = True
                    dstart, dend = valid[0].bounds()
                    start = max(start, dstart)
                    if dend:
                        end = min(end, dend)
                else:
                    reasons.append("ambiguous_deployment" if valid else "missing_active_deployment")
                refs.extend(d.ref for d in valid)
            else:
                keys = ("edge_id", "service", "environment")
        for name in keys:
            checks[name] = bool(left.value(name) and left.value(name) == right.value(name))
        reasons.extend(key + "_mismatch" for key, passed in checks.items() if not passed)
    ambiguous = "ambiguous_deployment" in reasons and len(reasons) == 1
    status = "conflicted" if ambiguous else ("unresolved" if reasons else "supported")
    return Link(
        kind,
        left.ref,
        right.ref if right else None,
        tuple(k for k, v in checks.items() if v),
        tuple(reasons),
        tuple(sorted(refs)),
        start,
        end,
        status,
        "high" if not reasons else "unknown",
    )


def unique(links: list[Link]) -> list[Link]:
    """Never select by proximity or arrival order. A gateway may have many SDK attempts."""
    accepted = [link for link in links if link.status == "supported"]
    origins = Counter(link.origin for link in accepted)
    targets = Counter(link.candidate for link in accepted)
    return [
        replace(link, status="conflicted", confidence="unknown", reasons=("multiple_candidates",))
        if link.status == "supported"
        and (
            origins[link.origin] > 1
            or (link.kind != "application_gateway" and targets[link.candidate] > 1)
        )
        else link
        for link in links
    ]


def retired_mappings(gateways: list[Event], policy: Policy) -> dict[str, str]:
    """Only an explicit correction of the same producer's original event can retire it."""
    by_id = {(r.producer, r.identifier): r for r in gateways}
    retired = {}
    for row in sorted(gateways, key=lambda r: (r.available, r.ref)):
        old = by_id.get((row.producer, row.value("supersedes")))
        if (
            old
            and row.producer in policy.gateways
            and row.available > old.available
            and row.time == old.time
            and row.value("interaction_id")
            and all(
                row.value(k) and row.value(k) == old.value(k)
                for k in ("service", "environment", "edge_id", "build")
            )
        ):
            retired[old.ref] = row.ref
    return retired


def match(rows: list[Event], policy: Policy) -> list[Link]:
    groups: dict[str, list[Event]] = defaultdict(list)
    for row in sorted(rows, key=lambda r: r.ref):
        groups[row.source].append(row)
    deployments = tuple(groups["deployment"])
    retired = retired_mappings(groups["gateway"], policy)
    result: list[Link] = []
    citation_count = 0
    for kind, src, dest, key, other in (
        ("sdk_s3", "application", "cloudtrail", "sdk_request_id", "request_id"),
        ("application_gateway", "application", "gateway", "interaction_id", "interaction_id"),
        ("edge_gateway", "waf", "gateway", "edge_id", "edge_id"),
    ):
        candidates: list[Link] = []
        for origin in groups[src]:
            options: list[Event | None] = []
            bindings: dict[tuple[str, ...], str] = {}
            for target in groups[dest]:
                identifier = origin.value(key)
                # Include near misses for review, never as a substitute for an identifier.
                near = abs(origin.time - target.time) <= timedelta(seconds=policy.seconds)
                context = ("bucket", "key") if kind == "sdk_s3" else ("service", "environment")
                if (identifier and identifier == target.value(other)) or (
                    near and all(origin.value(k) == target.value(k) for k in context)
                ):
                    options.append(target)
            if len(candidates) + len(result) + max(1, len(options)) > MAX_LINKS:
                raise ValueError("Too many alternatives for a lab case")
            for option in options or [None]:
                option_link = compare(kind, origin, option, policy, deployments)
                if option and dest == "gateway":
                    if option.ref in retired:
                        option_link = replace(
                            option_link,
                            status="unresolved",
                            confidence="unknown",
                            reasons=("superseded_mapping",),
                            evidence=tuple(sorted((*option_link.evidence, retired[option.ref]))),
                        )
                    elif option_link.status == "supported":
                        binding = tuple(
                            option.value(k)
                            for k in (
                                "edge_id",
                                "interaction_id",
                                "build",
                                "environment",
                                "service",
                            )
                        )
                        if binding in bindings:
                            option_link = replace(
                                option_link,
                                status="unresolved",
                                confidence="unknown",
                                reasons=("corroborating_mapping",),
                                evidence=tuple(sorted((*option_link.evidence, bindings[binding]))),
                            )
                        else:
                            bindings[binding] = option.ref
                citation_count += len(option_link.evidence)
                if citation_count > MAX_LINKS * 3:
                    raise ValueError("Too many citations for a lab case")
                candidates.append(option_link)
        result.extend(unique(candidates))
    return result
