"""Bounded export decoding. Authority, arrival time and aliases belong to the local catalog."""

import hashlib
import json
import re
from dataclasses import dataclass, field
from datetime import datetime
from pathlib import Path
from typing import Any

Row = dict[str, Any]
VERSION = "saml-lab-1.0"
MAX_BYTES = 2_000_000


def require(ok: object) -> None:
    if not ok:
        raise ValueError("Invalid or inconsistent identity export")


def obj(value: Any) -> Row:
    require(isinstance(value, dict))
    return dict(value)


def unique(pairs: list[tuple[str, Any]]) -> Row:
    require(len(pairs) == len(dict(pairs)))
    return dict(pairs)


def decode(data: bytes) -> Row:
    require(0 < len(data) <= MAX_BYTES)
    return obj(
        json.loads(
            data.decode("utf8"), object_pairs_hook=unique, parse_constant=lambda _: require(False)
        )
    )


def canonical(value: Any) -> bytes:
    return json.dumps(value, sort_keys=True, separators=(",", ":"), allow_nan=False).encode()


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def instant(s: str) -> datetime:
    require(
        isinstance(s, str) and re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,6})?Z", s)
    )
    return datetime.fromisoformat(s)


def expiration(s: str) -> datetime:
    # CloudTrail STS examples also use an English UTC month and a 12-hour clock.
    if isinstance(s, str) and s.endswith("Z"):
        return instant(s)
    month, rest = s.split(" ", 1)
    n = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split().index(month) + 1
    stamp, meridiem = rest.rsplit(" ", 1)
    require(meridiem in ("AM", "PM"))
    t = datetime.strptime(f"{n} {stamp} +0000", "%m %d, %Y, %H:%M:%S %z")
    require(1 <= t.hour <= 12)
    return t.replace(hour=t.hour % 12 + (12 if meridiem == "PM" else 0))


def text(v: Any) -> str:
    require(isinstance(v, str) and 0 < len(v) <= 1024 and v.isprintable() and v == v.strip())
    return str(v)


def key_id(v: Any) -> str | None:
    # Do not put a provider credential identifier into a projection.
    if isinstance(v, str) and re.fullmatch(r"ASIA[A-Z0-9]{16}", v):
        return digest(v.encode())
    return None


@dataclass(frozen=True)
class Event:
    ref: str
    source: str
    native: str
    at: datetime
    received: datetime
    data: Row = field(repr=False)
    raw: bytes = field(repr=False)


def cloud(row: Row, confirmed: bool) -> Row:
    require(re.fullmatch(r"1\.(0[7-9]|10|11)", text(row["eventVersion"])))
    require(re.fullmatch(r"[\da-fA-F]{8}-(?:[\da-fA-F]{4}-){3}[\da-fA-F]{12}", row["eventID"]))
    service, action = text(row["eventSource"]), text(row["eventName"])
    management = row["eventCategory"] == "Management"
    require(management or row["eventCategory"] == "Data")
    require(row.get("managementEvent", management) is management)
    params = obj(row.get("requestParameters") or {})
    result = obj(row.get("responseElements") or {})
    identity = obj(row.get("userIdentity") or {})
    data: Row = dict(
        service=service,
        action=action,
        recipient=row.get("recipientAccountId"),
        region=row.get("awsRegion"),
        request=row.get("requestID"),
    )
    failed = any(k in v for v in (row, result) for k in ("errorCode", "errorMessage"))
    if management:
        require(not confirmed)
        data.update(kind="management", failed=failed)
        if (service, action) != ("sts.amazonaws.com", "AssumeRoleWithSAML") or failed:
            return data
        if identity.get("type") != "SAMLUser" or row.get("readOnly", True) is not True:
            return data
        creds = obj(result.get("credentials") or {})
        assumed = obj(result.get("assumedRoleUser") or {})
        data.update(
            kind="issuance",
            key=key_id(creds.get("accessKeyId")),
            expires=creds.get("expiration"),
            role=params.get("roleArn"),
            provider=params.get("principalArn"),
            session=assumed.get("arn"),
            principal=assumed.get("assumedRoleId"),
            issuer=result.get("issuer"),
            subject=result.get("subject"),
            subject_type=result.get("subjectType"),
            audience=result.get("audience"),
        )
        return data
    require(
        (service, action) == ("s3.amazonaws.com", "GetObject") and row.get("readOnly", True) is True
    )
    session = obj(identity.get("sessionContext") or {})
    role = obj(session.get("sessionIssuer") or {})
    codes = [v["errorCode"] for v in (row, result) if "errorCode" in v]
    denied = bool(codes) and all(c in ("AccessDenied", "AccessDeniedException") for c in codes)
    require(not (failed and confirmed))
    data.update(
        kind="object",
        key=key_id(identity.get("accessKeyId")),
        account=identity.get("accountId"),
        identity_type=identity.get("type"),
        role=role.get("arn"),
        role_type=role.get("type"),
        owner=role.get("accountId"),
        role_id=role.get("principalId"),
        session=identity.get("arn"),
        principal=identity.get("principalId"),
        created=obj(session.get("attributes") or {}).get("creationDate"),
        bucket=text(params["bucketName"]),
        path=text(params["key"]),
        outcome="denied" if denied else "success" if confirmed else "unknown",
    )
    return data


def graph(source: str, row: Row) -> Row:
    if source == "signins":
        code = obj(row["status"])["errorCode"]
        require(type(code) is int)
        return dict(
            kind="signin",
            user=text(row["userId"]),
            ip=row.get("ipAddress"),
            application=row.get("appId"),
            device=obj(row.get("deviceDetail") or {}).get("deviceId"),
            correlation=row.get("correlationId"),
            success=code == 0,
        )
    targets = row["targetResources"]
    require(isinstance(targets, list) and len(targets) <= 100)
    return dict(
        kind="directory",
        activity=text(row["activityDisplayName"]),
        result=row.get("result"),
        actor=obj(obj(row.get("initiatedBy") or {}).get("user") or {}).get("id"),
        targets=[obj(t).get("id") for t in targets],
        correlation=row.get("correlationId"),
    )


def history(source: str, row: Row) -> Row:
    start, end = instant(row["validFrom"]), instant(row["validTo"])
    require(start < end)
    data: Row = dict(kind=source, start=start, end=end)
    if source in ("mapping", "resolution"):
        for k in ("issuer", "subject", "tenant", "user", "provider"):
            data[k] = text(row[k])
        if source == "resolution":
            data.update(confirms=text(row["confirms"]), supersedes=text(row["supersedes"]))
    else:
        require(source in ("bucket", "trust"))
        data.update(resource=text(row["resource"]), policy=obj(row["policy"]))
    return data


def parse(meta: Row, raw: bytes) -> list[Event]:
    page = decode(raw)
    source = meta["source"]
    received = instant(meta["received"])
    labels = obj(meta["labels"])
    confirmed = meta.get("confirmedReads", [])
    require(isinstance(confirmed, list) and set(confirmed) <= labels.keys())
    stamp = {"cloud": "eventTime", "signins": "createdDateTime", "directory": "activityDateTime"}
    envelope = (
        "Records"
        if source == "cloud"
        else "value"
        if source in ("signins", "directory")
        else "rows"
    )
    records = page[envelope]
    require(isinstance(records, list) and len(records) <= 500)
    require("@odata.nextLink" not in page)
    result = []
    for record in records:
        row = obj(record)
        native = text(row["eventID" if source == "cloud" else "id"])
        ref = text(labels[native])
        require(len(native) <= 64 and re.fullmatch(r"[A-Z][0-9]{1,5}", ref))
        at = instant(row[stamp.get(source, "recordedAt")])
        require(at <= received)
        if source == "cloud":
            data = cloud(row, native in confirmed)
        elif source in ("signins", "directory"):
            require(not confirmed)
            data = graph(source, row)
            data["tenant"] = text(meta["tenant"])
        else:
            require(not confirmed)
            data = history(source, row)
        result.append(Event(ref, source, native, at, received, data, canonical(row)))
    require({e.native for e in result} == labels.keys())
    return result


def load(root: Path, catalog: Row, cutoff: datetime) -> list[Event]:
    pages = catalog["pages"]
    require(catalog["version"] == VERSION and isinstance(pages, list) and len(pages) <= 64)
    events = []
    total = 0
    for meta in pages:
        if instant(meta["received"]) > cutoff:
            continue
        name = text(meta["file"])
        require(re.fullmatch(r"[a-z0-9-]+\.json", name))
        path = root / name
        require(path.is_file() and path.resolve().parent == root.resolve())
        with path.open("rb") as stream:
            raw = stream.read(MAX_BYTES + 1)
        total += len(raw)
        require(total <= MAX_BYTES and digest(raw) == meta["sha256"])
        events.extend(parse(meta, raw))
        require(len(events) <= 1000)
    return events
