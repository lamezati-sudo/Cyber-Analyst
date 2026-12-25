"""Resolve local observations independently from the cloud account decision."""

from datetime import datetime, timedelta
from ipaddress import ip_address, ip_network
from pathlib import Path

from backend.identity.handoff import TIMES, inputs
from backend.identity.replay import assess
from backend.identity.sources import Row, instant, require

from .sources import VERSION, Event, catalog, distinct, load

SKEW = timedelta(seconds=2)
FIELDS = ("src", "sport", "dst", "dport", "protocol")
PRIVATE = tuple(
    ip_network(net) for net in ("10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "fc00::/7")
)


def active(row: Event, at: datetime) -> bool:
    return row.at <= at < datetime.fromisoformat(row.data["until"])


def resolve(rows: list[Event], zone: str, ip: str, at: datetime) -> Row:
    """Retain overlapping leases as conflicts. Never select by latest file."""
    local = [r for r in rows if r.data["zone"] == zone]
    leases = [
        r
        for r in local
        if r.feed == "dhcp" and r.data["confirmed"] and r.data["ip"] == ip and active(r, at)
    ]
    macs = {r.data["mac"] for r in leases}
    assets = [
        r
        for r in local
        if r.feed == "inventory" and active(r, at) and (r.data["mac"] in macs or r.data["ip"] == ip)
    ]
    refs = sorted(r.ref for r in leases + assets)
    unresolved = dict(endpoint=None, owner=None, refs=refs)
    if not any(ip_address(ip) in network for network in PRIVATE):
        return dict(unresolved, status="public_or_shared_address")
    if len(macs) > 1 or any(
        (macs and r.data["mac"] not in macs) or r.data["ip"] not in (None, ip) for r in assets
    ):
        return dict(unresolved, status="conflicting_lease")
    devices = {r.data["endpoint"] for r in assets}
    if len(devices) != 1:
        return dict(unresolved, status="ambiguous_device" if devices else "no_binding")
    owners = {r.data["owner"] for r in assets}
    shared = any(r.data["shared"] for r in assets)
    return dict(
        endpoint=devices.pop(),
        status="shared_host" if shared else "bound",
        owner=owners.pop() if len(owners) == 1 and not shared else None,
        refs=refs,
    )


def coverage(rows: list[Event], flow: Event) -> Row:
    windows = [
        e
        for e in rows
        if e.feed == "sensor"
        and e.data["sensor"] == flow.source
        and e.data["zone"] == flow.data["zone"]
        and active(e, flow.at)
    ]
    state = "unknown" if not windows else "overlap"
    if len(windows) == 1:
        w = windows[0].data
        state = w["placement"] if w["status"] == "covered" else w["status"]
    return dict(state=state, refs=sorted(e.ref for e in windows))


def related(rows: list[Event], record: Event, kind: str, process: str) -> list[Event]:
    d = record.data
    return [
        e
        for e in rows
        if e.data["kind"] == kind
        and e.data["zone"] == d["zone"]
        and e.data["endpoint"] == d["endpoint"]
        and e.data["process"] == process
    ]


def creation(rows: list[Event], record: Event) -> Event | None:
    d = record.data
    matches = related(rows, record, "process", d["process"])
    if len(matches) != 1:
        return None
    process = matches[0]
    if process.at > record.at or process.data["image"].casefold() != d["image"].casefold():
        return None
    if (
        process.data["pid"] is not None
        and d["pid"] is not None
        and str(process.data["pid"]) != str(d["pid"])
    ):
        return None
    return process


def dns_context(rows: list[Event], flow: Event, endpoint: str) -> list[str]:
    """Supporting context only. A DNS answer cannot prove use by a process."""
    d = flow.data
    return [
        e.ref
        for e in rows
        if e.feed == "dns"
        and e.source == flow.source
        and e.data["zone"] == d["zone"]
        and e.data["src"] == d["src"]
        and e.data["answered"]
        and d["dst"] in e.data["answers"]
        and timedelta(0) <= flow.at - e.at <= timedelta(seconds=60)
        and coverage(rows, e)["state"] == "internal"
        and resolve(rows, d["zone"], d["src"], e.at)["endpoint"] == endpoint
    ]


def candidate(rows: list[Event], net: Event, flows: list[Event]) -> Row:
    d = net.data
    result: Row = dict(observation=net.ref, endpoint=d["endpoint"], status="unresolved")
    if not d["enabled"]:
        return dict(result, reason="network_collection_disabled")
    if not d["initiated"]:
        return dict(result, reason="outbound_direction_unverified")
    process = creation(rows, net)
    if process is None:
        return dict(result, reason="missing_or_conflicting_process")
    result["process"] = process.ref
    binding = resolve(rows, d["zone"], d["src"], net.at)
    result["binding"] = binding
    if binding["endpoint"] != d["endpoint"]:
        return dict(result, reason="device_not_verified")
    matches = [
        f
        for f in flows
        if f.data["zone"] == d["zone"]
        and all(f.data[k] == d[k] for k in FIELDS)
        and abs(f.at - net.at) <= SKEW
    ]
    if not matches:
        return dict(result, reason="no_compatible_flow")
    result["candidates"] = [f.ref for f in matches]
    if len(matches) != 1:
        return dict(result, reason="ambiguous_flow")
    flow = matches[0]
    if "^" in flow.data["history"] or flow.data["state"] in ("OTH", "RSTRH", "SHR"):
        return dict(result, reason="flow_direction_uncertain")
    observation = coverage(rows, flow)
    result["coverage"] = observation
    if observation["state"] != "internal":
        return dict(result, reason="sensor_path_unverified")
    binding2 = resolve(rows, d["zone"], d["src"], flow.at)
    result["flow_binding"] = binding2
    if binding2["endpoint"] != d["endpoint"] or binding2["refs"] != binding["refs"]:
        return dict(result, reason="binding_changed")
    return dict(
        result,
        reason="compatible",
        flow=flow.ref,
        delta_ms=round((flow.at - net.at).total_seconds() * 1000, 3),
        tuple={k: d[k] for k in FIELDS},
        dns_context=dns_context(rows, flow, d["endpoint"]),
    )


def local(rows: list[Event], cutoff: datetime) -> Row:
    visible = distinct([e for e in rows if e.received <= cutoff])
    flows = [e for e in visible if e.feed == "conn"]
    networks = [e for e in visible if e.data["kind"] == "network"]
    leads = [candidate(visible, n, flows) for n in networks]
    matched = []
    for lead in leads:
        if lead["reason"] != "compatible":
            continue
        if sum(lead["flow"] in other.get("candidates", []) for other in leads) != 1:
            lead.update(reason="ambiguous_endpoint_observations")
            del lead["flow"]
            continue
        lead.update(status="corroborated", reason="same_outbound_flow")
        matched.append(lead["flow"])
    processes = []
    for p in visible:
        if p.data["kind"] != "process":
            continue
        d = p.data
        parents = related(visible, p, "process", d["parent"]) if d["parent"] else []
        parent = None
        if (
            len(parents) == 1
            and parents[0].at <= p.at
            and parents[0].ref != p.ref
            and (
                not d["parent_image"]
                or parents[0].data["image"].casefold() == str(d["parent_image"]).casefold()
            )
        ):
            parent = parents[0].ref
        files = [
            e.ref for e in related(visible, p, "file", d["process"]) if creation(visible, e) == p
        ]
        processes.append(
            dict(
                ref=p.ref,
                endpoint=d["endpoint"],
                parent=parent,
                files=files,
                image=d["image"].replace("\\", "/").split("/")[-1],
            )
        )
    return dict(
        version=VERSION,
        cutoff=cutoff.isoformat(),
        processes=processes,
        links=leads,
        observed_connections=len(flows),
        endpoint_connections=len(networks),
        corroborated_flows=len(matched),
        independent_alerts=0,
        unmatched_connections=[f.ref for f in flows if f.ref not in matched],
        network_evidence="observed" if networks else "unobserved",
        skew_limit_ms=int(SKEW.total_seconds() * 1000),
        evidence=[
            dict(
                ref=e.ref,
                source=e.source,
                kind=e.data["kind"],
                at=e.at.isoformat(),
                received=e.received.isoformat(),
            )
            for e in visible
        ],
    )


def combine(root: Path, rows: list[Event], through: str) -> Row:
    require(through in TIMES)
    cutoff = instant(through)
    cloud_catalog, events = inputs(root, through)
    cloud = assess(events, cloud_catalog["scope"], cutoff)
    egress = catalog(root).get("public_egress")
    shared = bool(egress and any(e.source == "signins" and e.data["ip"] == egress for e in events))
    return dict(
        local=local(rows, cutoff),
        cloud=cloud,
        relationship=dict(
            status="unresolved",
            reason="no_device_bound_cloud_request",
            shared_signin_address=shared,
            operator="unknown",
            endpoint="unknown",
        ),
    )


def investigate(root: Path, through: str) -> Row:
    return combine(root, load(root, instant(through)), through)
