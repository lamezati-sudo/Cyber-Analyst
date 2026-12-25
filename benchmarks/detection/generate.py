"""Build visible evidence only. No verdicts, case IDs or seed fields enter the engine."""

import random
from collections.abc import Iterator
from dataclasses import replace

from backend.detection.engine import Bundle
from backend.endpoint.sources import parse as parse_host
from backend.identity.sources import Event, canonical, digest, instant, parse
from benchmarks.endpoint import generate as endpoint
from benchmarks.identity.generate import (
    BUCKET,
    ROLE,
    build,
    feeds,
    issuance,
    mapping,
    read,
    time,
    uid,
)


def context(ref, source, minute, kind, **fields):
    data = dict(kind=kind, **fields)
    when = instant(time(minute))
    return Event(ref, source, uid(ref), when, when, data, canonical(data))


def cases() -> Iterator[Bundle]:
    for minute in (18, 18, 23, 31, 35):
        yield cloud(minute)
    data = feeds()
    data["session"][2]["T1"] = issuance(subject="S1")
    data["initial"][2]["M3"] = mapping("M3", 9, 1, "S1")
    yield cloud(23, data)
    data = feeds()
    data["session"][2]["T1"]["responseElements"]["issuer"] = "https://other.example.invalid/"
    yield cloud(23, data)
    data = feeds()
    data["initial"][2]["M1"]["validFrom"] = "2027-01-04T03:12:00Z"
    yield cloud(23, data)
    data = feeds()
    data["session"][2]["T2"] = issuance("T2", "S1")
    for entry in data["session"][2].values():
        entry["responseElements"]["credentials"].pop("accessKeyId")
    for entry in data["access"][2].values():
        entry.get("userIdentity", {}).pop("accessKeyId", None)
    yield cloud(23, data)
    data = feeds()
    for i in (29, 30):
        entry = read(1)
        entry.update(eventID=uid(f"C{i}"), requestID=uid(f"retry{i}"))
        data["access"][2][f"C{i}"] = entry
    bundle = cloud(23, data, successes=[*range(1, 25), 29, 30])
    repeated = [r for r in bundle.cloud if r.ref in {f"C{i}" for i in range(1, 29)}]
    yield replace(bundle, cloud=bundle.cloud + repeated * 2)
    data = feeds()
    for row in data["access"][2].values():
        if row["eventCategory"] == "Data":
            row["errorCode"] = "AccessDenied"
    yield cloud(23, data, successes=[])
    data = feeds()
    base = cloud(23, {k: data[k] for k in ("signin", "initial", "session")})
    yield extend(
        base,
        context(
            "H1",
            "selector",
            12,
            "selector",
            role=ROLE,
            bucket=BUCKET,
            state="excluded",
            start=time(0),
            end=time(40),
        ),
    )
    yield extend(
        cloud(23),
        context(
            "J1",
            "approval",
            10,
            "ticket",
            role=ROLE,
            bucket=BUCKET,
            prefix="reports/",
            approved=True,
            start=time(10),
            end=time(20),
            max_keys=24,
        ),
    )
    yield replace(cloud(23), hosts=hosts())
    # First workspace in the two-tenant collision. The other is imported independently.
    yield cloud(18)
    yield cloud(31)
    yield extend(
        cloud(23),
        context(
            "V1",
            "range",
            18,
            "range",
            verified=True,
            status=206,
            request=uid("C1request"),
            bucket=BUCKET,
            path="reports/01.csv",
            first=0,
            last=511,
            total=2048,
        ),
    )
    data = feeds()
    for i in range(20, 25):
        data["access"][2][f"C{i}"].pop("responseElements", None)
    yield cloud(23, data, successes=range(1, 20))


def extend(bundle, extra):
    return replace(bundle, cloud=[*bundle.cloud, extra])


def cloud(minute, data=None, successes=None):
    config, files = build({k: v for k, v in (data or feeds()).items() if v[1] <= minute})
    rows = []
    for page in config["pages"]:
        if page["file"] == "access.json" and successes is not None:
            page["confirmedReads"] = [uid(f"C{i}") for i in successes]
        rows.extend(parse(page, files[page["file"]]))
    return Bundle(dict(config["scope"], bucket=BUCKET), rows, [], instant(time(minute)))


def hosts():
    config, files = endpoint.build(endpoint.feeds())
    return [
        parse_host(line, page)
        for page in config["files"]
        for line in files[page["file"]].splitlines(keepends=True)
    ]


def rename(bundle, seed):
    """Bijections within identifier namespaces on normalized fixture projections."""

    def tag(namespace, value):
        return digest(canonical([seed, namespace, value]))[:20]

    def swap(data, fields):
        result = data.copy()
        for key, ns in fields.items():
            if result.get(key):
                result[key] = tag(ns, result[key])
        return result

    scope = swap(bundle.scope, {"tenant": "tenant", "issuer": "issuer"})
    for key, ns in (("users", "account"), ("credentials", "credential"), ("subjects", "subject")):
        scope[key] = {tag(ns, k): v for k, v in scope[key].items()}
    cloud_rows = []
    for r in bundle.cloud:
        d = swap(
            r.data,
            dict(
                tenant="tenant",
                issuer="issuer",
                user="account",
                subject="subject",
                confirms="native",
                supersedes="native",
                request="request",
                key="credential",
            ),
        )
        cloud_rows.append(
            replace(
                r,
                native=tag("native", r.native),
                ref="E" + tag("cloud", r.ref),
                data=d,
                raw=canonical([tag("native", r.native), digest(r.raw)]),
            )
        )
    devices = []
    for h in bundle.hosts:
        d = swap(
            h.data,
            dict(endpoint="endpoint", process="guid", parent="guid", sensor="sensor", zone="zone"),
        )
        devices.append(
            replace(
                h,
                source=tag("sensor", h.source),
                ref="N" + tag("host", h.ref),
                data=d,
                raw=canonical([tag("host", h.ref), digest(h.raw)]),
            )
        )
    return replace(bundle, scope=scope, cloud=cloud_rows, hosts=devices)


def permute(bundle, seed):
    rows = bundle.cloud.copy()
    rng = random.Random(seed)
    rng.shuffle(rows)
    return replace(bundle, cloud=rows)
