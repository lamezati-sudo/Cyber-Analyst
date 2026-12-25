"""Bounded, read-only JSON Lines exports with explicit rotation generations."""

import re
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from ipaddress import ip_address
from pathlib import Path
from uuid import UUID

from backend.identity.sources import Row, canonical, decode, digest, instant, obj, require, text

VERSION = "endpoint-1.0"
MAX_BYTES = 4 * 1024 * 1024
MAX_LINES = 1000
FEEDS = ("conn", "dns", "dhcp", "sysmon", "inventory", "sensor")


@dataclass(frozen=True)
class Event:
    ref: str
    feed: str
    source: str
    at: datetime
    received: datetime
    data: Row = field(repr=False)
    raw: bytes = field(repr=False)


@dataclass(frozen=True)
class Cursor:
    offset: int = 0
    lines: int = 0
    prefix: str = digest(b"")
    stream: str = ""


@dataclass(frozen=True)
class Batch:
    stream: str
    cursor: Cursor
    rows: list[Event]
    complete: bool


def token(value: object) -> str:
    s = text(value)
    require(re.fullmatch(r"[A-Za-z0-9._-]{1,64}", s))
    return s


def guid(value: object) -> str:
    identifier = UUID(text(value))
    require(identifier.int)
    return str(identifier)


def port(value: object) -> int:
    require(type(value) is int or isinstance(value, str) and re.fullmatch("[0-9]{1,5}", value))
    n = int(str(value))
    require(0 < n <= 65535)
    return n


def address(value: object) -> str:
    s = text(value)
    require("%" not in s)
    return str(ip_address(s))


def mac(value: object) -> str:
    s = text(value).lower()
    require(re.fullmatch(r"(?:[0-9a-f]{2}:){5}[0-9a-f]{2}", s) and s != "00:00:00:00:00:00")
    return s


def wire(src: object, sport: object, dst: object, dport: object, proto: object) -> Row:
    protocol = text(proto).lower()
    require(protocol in ("tcp", "udp"))
    return dict(
        src=address(src), sport=port(sport), dst=address(dst), dport=port(dport), protocol=protocol
    )


def zeek(feed: str, row: Row) -> tuple[datetime, str, Row]:
    require(type(row["ts"]) in (int, float))
    at = datetime.fromtimestamp(row["ts"], UTC)
    if feed == "dhcp":
        types = row.get("msg_types", [])
        require(isinstance(types, list))
        data: Row = dict(kind="dhcp", confirmed=False)
        if (
            "ACK" in types
            and "NAK" not in types
            and all(k in row for k in ("assigned_addr", "mac", "lease_time"))
        ):
            seconds = row["lease_time"]
            require(type(seconds) in (int, float) and 0 < seconds <= 31536000)
            data.update(
                ip=address(row["assigned_addr"]),
                mac=mac(row["mac"]),
                confirmed=True,
                until=(at + timedelta(seconds=seconds)).isoformat(),
            )
        return at, digest(canonical(row)), data
    uid = token(row["uid"])
    data = wire(
        row["id.orig_h"], row["id.orig_p"], row["id.resp_h"], row["id.resp_p"], row["proto"]
    )
    data.update(kind=feed, uid=uid)
    if feed == "dns":
        answers = row.get("answers", [])
        require(isinstance(answers, list) and len(answers) <= 128)
        data.update(
            query=text(row["query"]),
            answers=[text(a) for a in answers],
            answered=row.get("rcode") == 0 and not row.get("rejected", False),
        )
        return (
            at,
            digest(canonical([uid, row["ts"], row["trans_id"], row["query"], row.get("qtype")])),
            data,
        )
    history = row.get("history", "")
    require(isinstance(history, str))
    data.update(state=row.get("conn_state"), history=history)
    return at, uid, data


def sysmon(row: Row, meta: Row) -> tuple[datetime, str, Row]:
    system = obj(row["System"])
    require(
        system["Provider"]["Name"] == "Microsoft-Windows-Sysmon"
        and system["Channel"] == "Microsoft-Windows-Sysmon/Operational"
        and text(system["Computer"]).casefold() == text(meta["computer"]).casefold()
    )
    event = str(system["EventID"])
    require(event in ("1", "3", "11"))
    number = str(system["EventRecordID"])
    require(re.fullmatch(r"[1-9][0-9]{0,19}", number))
    fields = obj(row["EventData"])
    at = datetime.strptime(text(fields["UtcTime"]), "%Y-%m-%d %H:%M:%S.%f").replace(tzinfo=UTC)
    data: Row = dict(
        process=guid(fields["ProcessGuid"]),
        image=text(fields["Image"]),
        endpoint=token(meta["endpoint"]),
        record=number,
        pid=fields.get("ProcessId"),
    )
    if event == "1":
        parent = fields.get("ParentProcessGuid")
        data.update(
            kind="process",
            parent=guid(parent) if parent else None,
            parent_image=fields.get("ParentImage"),
        )
    elif event == "3":
        direction = fields.get("Initiated")
        require(type(direction) is bool or direction in ("true", "false", None))
        data.update(
            kind="network",
            initiated=direction is True or direction == "true",
            enabled=meta.get("network_enabled") is True,
        )
        data.update(
            wire(
                fields["SourceIp"],
                fields["SourcePort"],
                fields["DestinationIp"],
                fields["DestinationPort"],
                fields["Protocol"],
            )
        )
    else:
        data.update(kind="file", target=text(fields["TargetFilename"]))
    return at, number, data


def interval(feed: str, row: Row) -> tuple[datetime, str, Row]:
    start, end = instant(row["start"]), instant(row["end"])
    require(start < end)
    data: Row = dict(kind=feed, until=end.isoformat())
    if feed == "inventory":
        require(type(row["shared"]) is bool)
        data.update(
            endpoint=token(row["endpoint"]),
            mac=mac(row["mac"]),
            shared=row["shared"],
            ip=address(row["ip"]) if row.get("ip") else None,
            owner=token(row["owner"]) if row.get("owner") else None,
        )
    else:
        require(row["placement"] in ("internal", "egress", "vpn", "proxy", "unknown"))
        require(row["status"] in ("covered", "gap", "unknown"))
        data.update(sensor=token(row["sensor"]), placement=row["placement"], status=row["status"])
    return start, token(row["id"]), data


def parse(raw: bytes, meta: Row) -> Event:
    require(0 < len(raw) <= 65536)
    row = decode(raw)
    source = token(meta["source"])
    feed = meta["feed"]
    require(feed in FEEDS)
    if feed == "sysmon":
        at, native, data = sysmon(row, meta)
    elif feed in ("inventory", "sensor"):
        at, native, data = interval(feed, row)
    else:
        at, native, data = zeek(feed, row)
    received = instant(meta["received"])
    require(at <= received)
    data["zone"] = token(meta["zone"])
    scope = [source, feed, data["zone"], data.get("endpoint"), native]
    ref = feed + "-" + digest(canonical(scope))[:20]
    return Event(ref, feed, source, at, received, data, raw)


def stream_id(meta: Row) -> str:
    # Filename changes on rotation. The source, feed and generation identify the stream.
    return digest(canonical([token(meta[k]) for k in ("source", "zone", "feed", "generation")]))


def read_batch(root: Path, meta: Row, prior: Cursor = Cursor(), limit: int = 100) -> Batch:
    require(
        1 <= limit <= MAX_LINES and 0 <= prior.offset <= MAX_BYTES and 0 <= prior.lines <= MAX_LINES
    )
    require(prior == Cursor() or prior.stream == stream_id(meta))
    name = text(meta["file"])
    require(re.fullmatch(r"[a-z0-9-]+\.jsonl", name))
    file = root / name
    require(file.is_file() and not file.is_symlink() and file.resolve().parent == root.resolve())
    with file.open("rb") as stream:
        raw = stream.read(MAX_BYTES + 1)
    require(len(raw) <= MAX_BYTES and digest(raw) == meta["sha256"] and prior.offset <= len(raw))
    prefix = raw[: prior.offset]
    require(
        digest(prefix) == prior.prefix
        and prefix.count(b"\n") == prior.lines
        and (not prior.offset or prefix.endswith(b"\n"))
    )
    rows: list[Event] = []
    offset = prior.offset
    while len(rows) < limit and offset < len(raw):
        stop = raw.find(b"\n", offset)
        if stop < 0:
            break
        rows.append(parse(raw[offset : stop + 1], meta))
        offset = stop + 1
    require(prior.lines + len(rows) <= MAX_LINES)
    return Batch(
        stream_id(meta),
        Cursor(offset, prior.lines + len(rows), digest(raw[:offset]), stream_id(meta)),
        rows,
        offset == len(raw),
    )


def catalog(root: Path) -> Row:
    with (root / "config/endpoint.json").open("rb") as stream:
        raw = stream.read(65537)
        require(len(raw) <= 65536)
        data = decode(raw)
    require(len(canonical(data)) <= 65536 and data["version"] == VERSION)
    files = data["files"]
    require(
        isinstance(files, list)
        and 0 < len(files) <= 32
        and len({stream_id(m) for m in files}) == len(files)
    )
    # Process the earliest receipt first even when a rotated page was listed later.
    data["files"] = sorted(files, key=lambda m: (instant(m["received"]), stream_id(m)))
    return data


def distinct(rows: list[Event]) -> list[Event]:
    require(len(rows) <= MAX_LINES)
    unique: dict[str, Event] = {}
    for row in sorted(rows, key=lambda r: (r.received, r.ref)):
        first = unique.setdefault(row.ref, row)
        require(first.raw == row.raw and first.data == row.data)
    return sorted(unique.values(), key=lambda r: (r.at, r.ref))


def load(root: Path, cutoff: datetime) -> list[Event]:
    rows = []
    size = 0
    for meta in catalog(root)["files"]:
        if instant(meta["received"]) <= cutoff:
            batch = read_batch(root / "fixtures/endpoint", meta, limit=MAX_LINES)
            size += batch.cursor.offset
            require(batch.complete and size <= MAX_BYTES)
            rows.extend(batch.rows)
    return distinct(rows)
