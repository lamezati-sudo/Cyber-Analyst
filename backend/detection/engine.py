"""Five reproducible triage rules. An input is one workspace's bounded bundle."""

import re
from collections import Counter, deque
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from pathlib import Path
from zoneinfo import ZoneInfo

from backend.endpoint.replay import local
from backend.endpoint.sources import Event as Host
from backend.endpoint.sources import distinct
from backend.identity.replay import assess, binding, visible
from backend.identity.sources import (
    Event,
    Row,
    canonical,
    decode,
    digest,
    expiration,
    instant,
    require,
)

VERSION = "triage-2.0"
RULES = ("R1", "R2", "R3", "R4", "R5")


@dataclass(frozen=True)
class Bundle:
    scope: Row
    cloud: list[Event]
    hosts: list[Host]
    cutoff: datetime


def policy() -> Row:
    return decode((Path(__file__).resolve().parents[2] / "config/detection.json").read_bytes())


def clock(value: str) -> int:
    require(re.fullmatch(r"(?:[01]\d|2[0-3]):[0-5]\d", value))
    return int(value[:2]) * 60 + int(value[3:])


def expected(at: datetime, rule: Row) -> bool:
    require(at.utcoffset() is not None)
    here = at.astimezone(UTC if rule["zone"] == "UTC" else ZoneInfo(rule["zone"]))
    minute = here.hour * 60 + here.minute
    for window in rule["windows"]:
        start, end = clock(window["start"]), clock(window["end"])
        days = window["days"]
        if start < end and here.weekday() in days and start <= minute < end:
            return True
        if start > end and (
            (here.weekday() in days and minute >= start)
            or ((here.weekday() - 1) % 7 in days and minute < end)
        ):
            return True
    return False


def validate(cfg: Row) -> None:
    require(cfg["version"] == VERSION)
    for rule in RULES:
        require(cfg[rule]["severity"] in ("low", "medium", "high") and cfg[rule]["name"])
    require(0 < len(cfg["R1"]["windows"]) <= 32)
    for w in cfg["R1"]["windows"]:
        require(
            clock(w["start"]) != clock(w["end"])
            and w["days"]
            and all(type(d) is int and 0 <= d <= 6 for d in w["days"])
        )
    if cfg["R1"]["zone"] != "UTC":
        ZoneInfo(cfg["R1"]["zone"])
    for n in (cfg["R2"]["threshold"], cfg["R2"]["seconds"], cfg["R5"]["seconds"]):
        require(type(n) is int and 1 <= n <= 86400)
    require(all(isinstance(cfg["R3"][k], str) and cfg["R3"][k] for k in ("parent", "child")))
    require(isinstance(cfg["R4"]["unusual_destinations"], list))


def unique_requests(rows: list[Event]) -> list[Event]:
    # Event redelivery is removed by visible(). Service retries have distinct request IDs.
    result = []
    seen: dict[tuple[str, str], Event] = {}
    for e in rows:
        d = e.data
        if d["kind"] == "object" and d["request"]:
            k = (d["recipient"], d["request"])
            if k in seen:
                require(seen[k].data == d and seen[k].at == e.at)
                continue
            seen[k] = e
        result.append(e)
    return result


def object_id(e: Event) -> tuple[str, str]:
    return e.data["bucket"], e.data["path"]


def bursts(reads: list[Event], rule: Row) -> list[list[Event]]:
    """Maximal episodes of qualifying windows (t - duration, t], retaining the peak."""
    active: deque[Event] = deque()
    counts: Counter[tuple[str, str]] = Counter()
    duration = timedelta(seconds=rule["seconds"])
    limit = rule["threshold"]
    episodes: list[list[Event]] = []
    peak = 0
    for e in sorted(reads, key=lambda r: (r.at, r.ref)):
        if e.data["outcome"] != "success":
            continue
        while active and active[0].at <= e.at - duration:
            k = object_id(active.popleft())
            counts[k] -= 1
            if not counts[k]:
                del counts[k]
        if len(counts) < limit:
            peak = 0
        active.append(e)
        counts[object_id(e)] += 1
        if len(counts) < limit:
            continue
        if not peak:
            episodes.append(list(active))
        elif len(counts) >= peak:
            episodes[-1] = list(active)
        peak = max(peak, len(counts))
    return episodes


def approved(ticket: Event, reads: list[Event], issue: Event) -> bool:
    d = ticket.data
    return bool(
        ticket.source == "approval"
        and d.get("approved") is True
        and reads
        and d["role"] == issue.data["role"]
        and d["prefix"]
        and len({object_id(r) for r in reads}) <= d["max_keys"]
        and all(
            r.data["bucket"] == d["bucket"]
            and r.data["path"].startswith(d["prefix"])
            and instant(d["start"]) <= r.at < instant(d["end"])
            for r in reads
        )
    )


def from_issuance(rows: list[Event], scope: Row) -> Row | None:
    issued = [r for r in rows if r.data["kind"] == "issuance"]
    if len(issued) != 1:
        return None
    issue = issued[0]
    d = issue.data
    if not (
        not d["failed"]
        and d["key"]
        and d["recipient"] == scope["owner"]
        and d["role"] == scope["role"]
        and d["provider"] == scope["provider"]
        and d["principal"]
        and d["session"]
        and d["expires"]
        and issue.at < expiration(d["expires"]) <= issue.at + timedelta(hours=12)
    ):
        return None
    return dict(issuance=issue.ref, **binding(rows, issue, scope))


def evaluate(bundle: Bundle, cfg: Row) -> Row:
    validate(cfg)
    cutoff = bundle.cutoff
    require(cutoff.utcoffset() is not None and len(bundle.cloud) <= 2000)
    rows = unique_requests(visible(bundle.cloud, cutoff))
    host = distinct([h for h in bundle.hosts if h.received <= cutoff])
    cloud = assess(rows, bundle.scope, cutoff)
    device = local(host, cutoff)
    records = {e.ref: e for e in rows}
    machines = {h.ref: h for h in host}
    require(records.keys().isdisjoint(machines))
    evidence = sorted([*cloud["evidence"], *device["evidence"]], key=lambda r: (r["at"], r["ref"]))
    objects = [e for e in rows if e.data["kind"] == "object"]
    outcomes = {e.ref: e.data["outcome"] for e in objects}
    for entry in evidence:
        if entry["ref"] in outcomes:
            entry["outcome"] = outcomes[entry["ref"]]
    counts = cloud["s3"]
    partial = []
    for item in rows:
        if item.source != "range" or item.data["kind"] != "range":
            continue
        d = item.data
        hits = [
            r
            for r in objects
            if r.data["request"] == d["request"]
            and object_id(r) == (d["bucket"], d["path"])
            and r.data["outcome"] == "success"
        ]
        if (
            len(hits) == 1
            and d["verified"] is True
            and d["status"] == 206
            and 0 <= d["first"] <= d["last"] < d["total"]
            and d["last"] - d["first"] + 1 < d["total"]
        ):
            partial.append(
                dict(
                    event=hits[0].ref,
                    receipt=item.ref,
                    bytes=d["last"] - d["first"] + 1,
                    total=d["total"],
                )
            )
    selectors = [
        e
        for e in rows
        if e.source == "selector"
        and e.data["kind"] == "selector"
        and e.data["role"] == bundle.scope["role"]
        and e.data["bucket"] == bundle.scope["bucket"]
        and instant(e.data["start"]) <= cutoff < instant(e.data["end"])
    ]
    coverage = "unverified"
    if len(selectors) == 1 and selectors[0].data["state"] in ("excluded", "covered"):
        coverage = selectors[0].data["state"]
    if objects and coverage == "excluded":
        coverage = "conflicting"
    observed = bool(objects)
    impact = dict(
        requests=counts["requests"] if observed else None,
        successes=len(counts["success"]) if observed else None,
        distinct_keys=counts["distinct_successful_keys"] if observed else None,
        denied=len(counts["denied"]) if observed else None,
        unknown=len(counts["unknown"]) if observed else None,
        partial=partial,
        coverage=coverage,
        selectors=[s.ref for s in selectors],
    )
    account = cloud["account_at_issuance"]
    if not objects:
        account = from_issuance(rows, bundle.scope) or account
    findings: dict[str, Row] = {}
    config_id = digest(canonical(cfg))
    gaps: dict[str, list[str]] = {k: [] for k in RULES}

    def add(rule: str, refs: list[str], reason: str, details: Row) -> None:
        refs = sorted(set(refs))
        require(refs and all(x in records or x in machines for x in refs))
        ident = digest(canonical([config_id, rule, refs]))
        findings[ident] = dict(
            id=ident,
            rule=rule,
            version=VERSION,
            severity=cfg[rule]["severity"],
            reason=reason,
            refs=refs,
            details=details,
        )

    for rule in ("R1", "R2"):
        if not objects:
            gaps[rule].append("No object evidence. Check selector history and delivery.")
        elif cloud["unlinked"]:
            gaps[rule].append("Some requests lack a uniquely verified session.")
        if coverage != "covered":
            gaps[rule].append("Object collection is incomplete or unverified.")
    if counts["unknown"]:
        gaps["R2"].append("Indeterminate outcomes excluded from successful reads.")
    for session in cloud["sessions"]:
        issue = records[session["issuance"]]
        activity = [records[ref] for ref in session["objects"]]
        unusual = [r for r in activity if not expected(r.at, cfg["R1"])]
        if unusual:
            add(
                "R1",
                [issue.ref, *[r.ref for r in unusual]],
                "GetObject activity outside the expected schedule.",
                dict(
                    zone=cfg["R1"]["zone"], operations=len(unusual), first=unusual[0].at.isoformat()
                ),
            )
        for window in bursts(activity, cfg["R2"]):
            tickets = [
                t.ref for t in rows if t.data["kind"] == "ticket" and approved(t, window, issue)
            ]
            keys = {object_id(r) for r in window}
            add(
                "R2",
                [issue.ref, *[r.ref for r in window], *tickets],
                "Distinct successful reads reached the rolling threshold.",
                dict(
                    distinct_keys=len(keys),
                    start=window[0].at.isoformat(),
                    end=window[-1].at.isoformat(),
                    seconds=cfg["R2"]["seconds"],
                    threshold=cfg["R2"]["threshold"],
                    locations=sorted({b + "/" + p.rpartition("/")[0] for b, p in keys}),
                    tickets=tickets,
                    review="Possible approved export. Investigate denials separately."
                    if tickets
                    else "Review purpose and delivery.",
                ),
            )
    processes = {p["ref"]: p for p in device["processes"]}
    pairs = {}
    if not processes:
        gaps["R3"].append("Process creation records unavailable.")
    for ref, p in processes.items():
        if p["image"].casefold() != cfg["R3"]["child"].casefold():
            continue
        parent = processes.get(p["parent"])
        if not parent:
            gaps["R3"].append("Parent creation missing or ambiguous.")
        elif parent["image"].casefold() == cfg["R3"]["parent"].casefold():
            pairs[ref] = parent["ref"]
            add(
                "R3",
                [parent["ref"], ref],
                "Configured parent and child sequence observed.",
                dict(endpoint=p["endpoint"], parent=parent["image"], child=p["image"]),
            )
    if not device["links"]:
        gaps["R4"].append("Endpoint network records unavailable.")
    for link in device["links"]:
        if link["status"] != "corroborated":
            gaps["R4"].append(link["reason"])
            continue
        ref = link["process"]
        refs = [
            ref,
            link["flow"],
            link["observation"],
            *link["binding"]["refs"],
            *link["coverage"]["refs"],
            *link["dns_context"],
        ]
        unusual_flow = link["tuple"]["dst"] in cfg["R4"]["unusual_destinations"]
        add(
            "R4",
            refs,
            "One outbound flow corroborated by Sysmon and Zeek.",
            dict(
                endpoint=link["endpoint"],
                process_image=processes[ref]["image"],
                process_ref=ref,
                binding=link["binding"]["status"],
                delta_ms=link["delta_ms"],
                connection=link["tuple"],
                unusual_destination=unusual_flow,
            ),
        )
        if not unusual_flow or ref not in pairs:
            continue
        times = [machines[k].at for k in (pairs[ref], ref, link["flow"], link["observation"])]
        if max(times) - min(times) <= timedelta(seconds=cfg["R5"]["seconds"]):
            add(
                "R5",
                [pairs[ref], *refs],
                "Review the process sequence and unusual outbound destination together.",
                dict(
                    endpoint=link["endpoint"],
                    signals=["process sequence", "unusual destination"],
                    sources=["sysmon", "zeek"],
                    cloud_link="unresolved",
                ),
            )
    if gaps["R3"] or gaps["R4"]:
        gaps["R5"].append("Incomplete process or network context.")
    return dict(
        version=VERSION,
        configuration=cfg,
        config_id=config_id,
        cutoff=cutoff.astimezone(UTC).isoformat(),
        account=account,
        impact=impact,
        sessions=cloud["sessions"],
        unlinked=cloud["unlinked"],
        findings=sorted(findings.values(), key=lambda f: (f["rule"], f["id"])),
        gaps={k: sorted(set(v)) for k, v in gaps.items()},
        evidence=evidence,
        operator="unknown",
        delivery="unknown",
        cloud_endpoint="unknown",
        assessment="Review only. No compromise, theft or complete transfer established.",
    )
