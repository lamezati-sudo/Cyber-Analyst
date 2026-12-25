"""Build an analyst-safe projection of one immutable synthetic evidence bundle."""

import json
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from backend.endpoint.sources import Event as Host
from backend.identity.sources import Event, Row, canonical, digest, instant, require
from benchmarks.detection.generate import cases

from .engine import Bundle


def demo() -> Bundle:
    records = list(cases())
    base = records[5]

    def supplement(ref: str, source: str, fields: Row) -> Event:
        at = instant("2027-01-04T02:07:00Z")
        fields.update(start="2027-01-04T02:00:00Z", end="2027-01-04T03:00:00Z")
        return Event(ref, source, ref, at, at, fields, canonical(fields))

    inventory = supplement(
        "I1",
        "registry",
        dict(
            kind="registration",
            device="9493cc45-fe56-5a71-85fe-71ca3685c506",
            endpoint="laptop-15",
            tenant=base.scope["tenant"],
        ),
    )
    selector = supplement(
        "H1",
        "selector",
        dict(
            kind="selector", bucket=base.scope["bucket"], role=base.scope["role"], state="covered"
        ),
    )
    return replace(base, cloud=[*base.cloud, inventory, selector], hosts=records[13].hosts)


# Only fixture fields on this list can leave the importer in the source excerpt.
PUBLIC = set(
    """eventID eventName eventSource eventTime eventCategory requestID awsRegion errorCode requestParameters
bucketName key roleArn principalArn id ipAddress createdDateTime deviceDetail deviceId userId activityDisplayName
activityDateTime validFrom validTo kind role bucket prefix start end max_keys approved endpoint device state
first last total status verified request path owner zone mac shared assigned_addr lease_time msg_types ts uid
id.orig_h id.orig_p id.resp_h id.resp_p proto query answers history conn_state sensor placement
System Computer EventID EventRecordID EventData ProcessGuid ParentProcessGuid ProcessId ParentProcessId
SourceIp SourcePort DestinationIp DestinationPort Initiated UtcTime Protocol resource policy Statement Effect
Principal Action Resource AWS Federated Version""".split()
)


def excerpt(raw: Row) -> Row:
    def safe(x: Any) -> Any:
        if isinstance(x, dict):
            return {k: safe(v) for k, v in x.items() if k in PUBLIC}
        if isinstance(x, list):
            return [safe(v) for v in x]
        return x

    return {k: safe(v) for k, v in raw.items() if k in PUBLIC}


def normalized(row: Row) -> Row:
    result = {}
    for k, v in row.items():
        if k in (
            "key",
            "target",
            "tenant",
            "actor",
            "correlation",
            "application",
            "targets",
            "issuer",
        ):
            continue
        if k in ("image", "parent_image") and v:
            v = v.replace("\\", "/").split("/")[-1]
        if isinstance(v, datetime):
            v = v.astimezone(UTC).isoformat()
        result[k] = v
    return result


def project(b: Bundle, r: Row) -> Row:
    originals: dict[str, Host | Event] = {e.ref: e for e in b.cloud if e.received <= b.cutoff}
    originals.update({h.ref: h for h in b.hosts if h.received <= b.cutoff})
    records: dict[str, Row] = {}
    index: set[tuple[str, str, str, str]] = set()
    edges: list[Row] = []
    scope = b.scope

    def add(kind: str, value: Any, ref: str) -> None:
        if value:
            index.add((kind, str(value).strip().casefold(), ref, records[ref]["at"]))

    for item in r["evidence"]:
        ref = item["ref"]
        event = originals[ref]
        d = event.data
        fields = normalized(d)
        raw = json.loads(event.raw)
        source = event.feed if isinstance(event, Host) else event.source
        records[ref] = dict(
            **item, feed=source, fields=fields, original=excerpt(raw), digest=digest(event.raw)
        )
        alias = scope["users"].get(d.get("user"))
        if alias:
            fields["alias"] = alias
        credential = scope["credentials"].get(d.get("key"))
        if credential:
            fields["credential"] = credential
        for value in (
            ref,
            d.get("record"),
            raw.get("eventID"),
            raw.get("id"),
            d.get("uid"),
            d.get("request"),
        ):
            add("event", value, ref)
        for key in ("ip", "src", "dst"):
            add("ip", d.get(key), ref)
        for value in (d.get("endpoint"), d.get("device"), raw.get("System", {}).get("Computer")):
            add("device", value, ref)
        for value in (
            alias,
            d.get("user"),
            d.get("principal"),
            d.get("role"),
            d.get("session"),
            credential,
        ):
            add("account", value, ref)
        for key in ("bucket", "path", "resource", "role"):
            add("resource", d.get(key), ref)
        if d.get("bucket") and d.get("path"):
            add("resource", "s3://" + d["bucket"] + "/" + d["path"], ref)

    def edge(
        left: str,
        right: str,
        kind: str,
        method: str,
        refs: list[str],
        confidence: str = "observed",
        conflicts: list[str] | None = None,
        start: str | None = None,
        end: str | None = None,
    ) -> None:
        require(refs and all(ref in records for ref in refs))
        times = sorted(records[ref]["at"] for ref in refs)
        edges.append(
            dict(
                left=left,
                right=right,
                kind=kind,
                method=method,
                refs=sorted(set(refs)),
                confidence=confidence,
                conflicts=conflicts or [],
                start=start or times[0],
                end=end or times[-1],
            )
        )

    for ref, item in records.items():
        d = item["fields"]
        if item["kind"] == "signin" and d["success"] and d.get("alias"):
            conflicts = [
                k
                for k, x in records.items()
                if k != ref and x["kind"] == "signin" and x["fields"]["ip"] == d["ip"]
            ]
            edge(
                d["alias"],
                d["ip"],
                "sign-in",
                "Source address in sign-in. Shared egress cannot identify a device.",
                [ref, *conflicts],
                "observed",
                conflicts,
            )
            sign = originals[ref]
            matches = [
                x
                for x in b.cloud
                if x.ref in records
                and x.source == "registry"
                and x.data["kind"] == "registration"
                and x.data["device"] == d["device"]
                and x.data["tenant"] == sign.data["tenant"] == scope["tenant"]
                and instant(x.data["start"]) <= sign.at < instant(x.data["end"])
            ]
            unique = {m.ref: m for m in matches}
            if len(unique) == 1:
                binding = next(iter(unique.values()))
                edge(
                    d["alias"],
                    binding.data["endpoint"],
                    "device sign-in",
                    "Tenant and registered device ID match at sign-in. No cloud request binding.",
                    [ref, binding.ref],
                    "corroborated",
                    start=item["at"],
                    end=item["at"],
                )
        if item["kind"] in ("trust", "bucket"):
            edge(
                d["resource"],
                "Policy " + ref,
                "permission context",
                "Dated policy snapshot only. Effective access remains unknown.",
                [ref],
                "configured",
                start=d["start"],
                end=d["end"],
            )
    for session in r["sessions"]:
        issue = session["issuance"]
        who = session["binding"]
        session_name = session["credential"] or issue
        data = records[issue]["fields"]
        maps = who.get("mappings", [])
        edge(
            who.get("account") or who["status"],
            session_name,
            "account at issuance",
            who["reason"].replace("_", " "),
            [issue, *maps, *who.get("audits", [])],
            who["status"],
            maps if who["status"] == "conflicted" else [],
            session["issued_at"],
            session["issued_at"],
        )
        edge(
            session_name,
            data["role"],
            "session",
            "STS issuance and expiry. End is exclusive.",
            [issue],
            "observed",
            start=session["issued_at"],
            end=session["expires"],
        )
        groups: dict[tuple[str, str], list[str]] = {}
        for ref in session["objects"]:
            obj = records[ref]["fields"]
            groups.setdefault((obj["bucket"], obj["outcome"]), []).append(ref)
        for (bucket, outcome), refs in groups.items():
            times = sorted(records[x]["at"] for x in refs)
            edge(
                session_name,
                bucket,
                "GetObject · " + outcome,
                "Unique credential, principal, session, role owner and lifetime. Inspect individual keys.",
                [issue, *refs],
                "corroborated",
                start=times[0],
                end=times[-1],
            )

    for finding in r["findings"]:
        refs = finding["refs"]
        details = finding["details"]
        for ref in refs:
            add("alert", finding["rule"], ref)
            add("alert", finding["id"], ref)
        if finding["rule"] == "R3":
            edge(
                details["parent"],
                details["child"],
                "parent process",
                "Same endpoint and parent process GUID in creation order.",
                refs,
                "corroborated",
            )
            edge(
                details["endpoint"],
                details["child"],
                "process creation",
                "Sysmon creation record on this endpoint.",
                refs,
            )
        if finding["rule"] == "R4":
            conn = details["connection"]
            flow = [x for x in refs if records[x]["kind"] in ("network", "conn")]
            times = sorted(records[x]["at"] for x in flow)
            edge(
                details["endpoint"],
                conn["src"],
                "address at connection",
                "Inventory and lease resolve one device at both observations.",
                refs,
                "corroborated",
                start=times[0],
                end=times[-1],
            )
            edge(
                details["process_image"],
                conn["dst"],
                "outbound flow",
                f"Same process, protocol and address/port tuple. Sensor delta {details['delta_ms']} ms.",
                refs,
                "corroborated",
                start=times[0],
                end=times[-1],
            )
            for ref in refs:
                if records[ref]["kind"] == "dns":
                    edge(
                        records[ref]["fields"]["query"],
                        conn["dst"],
                        "DNS answer",
                        "Recent answer on the same sensor. Process resolution unproven.",
                        [ref, *flow],
                        "context",
                    )
    gaps = sorted({msg for group in r["gaps"].values() for msg in group})
    gaps.extend(
        [
            "No device-bound cloud request. The operator and full delivery remain unknown.",
            "Policy snapshots cannot establish effective permissions.",
        ]
    )
    return dict(
        records=records,
        edges=edges,
        findings=r["findings"],
        impact=r["impact"],
        assessment=r["assessment"],
        account=r["account"]["account"] or r["account"]["status"],
        gaps=gaps,
        cutoff=r["cutoff"],
        version=r["version"],
        index=[dict(kind=k, term=t, ref=f, at=a) for k, t, f, a in sorted(index)],
    )
