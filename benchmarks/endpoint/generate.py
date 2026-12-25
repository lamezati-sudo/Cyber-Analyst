"""Create inert synthetic JSONL pages, independently from the P14 assertions."""

import argparse
import json
from pathlib import Path

from backend.endpoint.sources import VERSION
from backend.identity.sources import canonical, digest, instant

ROOT = Path(__file__).resolve().parents[2]
IP = "10.22.0.15"
TARGET = "198.51.100.52"
MAC = "02:00:00:00:00:15"
GUID = "{aed80ab3-5318-45f0-a820-82075e331c46}"
PARENT = "{8ccec623-3238-42fb-9da5-dca72409413b}"
IMAGE = r"D:\Training\UnlistedViewer.exe"
ZONE = "office"
ENDPOINT = "laptop-15"
SENSOR = "internal-1"


def utc(stamp):
    return "2027-01-04T" + stamp + "Z"


def ts(stamp):
    return instant(utc(stamp)).timestamp()


def system(number, event, stamp, **fields):
    return dict(
        System=dict(
            Provider=dict(Name="Microsoft-Windows-Sysmon"),
            Channel="Microsoft-Windows-Sysmon/Operational",
            Computer="LAPTOP-15.lab.invalid",
            EventID=event,
            EventRecordID=number,
        ),
        EventData=dict(
            dict(UtcTime="2027-01-04 " + stamp, ProcessGuid=GUID, ProcessId=3000, Image=IMAGE),
            **fields,
        ),
    )


def feeds():
    conn = {
        "ts": ts("02:11:20.400"),
        "uid": "CReportExample01",
        "id.orig_h": IP,
        "id.orig_p": 51920,
        "id.resp_h": TARGET,
        "id.resp_p": 443,
        "proto": "tcp",
        "conn_state": "SF",
        "history": "ShADadFf",
        "duration": 2.8,
        "orig_bytes": 512,
        "resp_bytes": 1340,
    }
    prev = {
        **conn,
        "uid": "CReportExample00",
        "ts": ts("02:10:55"),
        "id.orig_p": 51190,
        "id.resp_h": "203.0.113.8",
    }
    dns = {
        "ts": ts("02:11:17"),
        "uid": "CResolverExample",
        "id.orig_h": IP,
        "id.orig_p": 53221,
        "id.resp_h": "10.22.0.2",
        "id.resp_p": 53,
        "proto": "udp",
        "query": "archive.example.invalid",
        "trans_id": 172,
        "qtype": 1,
        "rcode": 0,
        "answers": [TARGET],
        "TTLs": [60.0],
    }
    lease = dict(
        ts=ts("01:58:00"),
        uids=["CLeaseExample"],
        msg_types=["REQUEST", "ACK"],
        assigned_addr=IP,
        mac=MAC,
        lease_time=3600.0,
    )
    inventory = dict(
        id="i15",
        start=utc("01:00:00"),
        end=utc("04:00:00"),
        endpoint=ENDPOINT,
        mac=MAC,
        shared=False,
        owner="Asha",
    )
    coverage = dict(
        id="office-1",
        sensor=SENSOR,
        placement="internal",
        status="covered",
        start=utc("01:55:00"),
        end=utc("03:00:00"),
    )
    return [
        ("inventory", "inventory", "assets", "02:01:00", [inventory]),
        ("coverage", "sensor", "collector", "02:02:00", [coverage]),
        ("leases", "dhcp", SENSOR, "02:03:00", [lease]),
        ("conn-previous", "conn", SENSOR, "02:11:10", [prev]),
        ("dns", "dns", SENSOR, "02:11:19", [dns]),
        (
            "windows",
            "sysmon",
            "windows-15",
            "02:11:35",
            [
                system(
                    810,
                    1,
                    "02:11:05.000",
                    Image=r"D:\Training\DocumentReader.exe",
                    ProcessGuid=PARENT,
                    ProcessId=2000,
                ),
                system(
                    811,
                    1,
                    "02:11:14.000",
                    ParentProcessGuid=PARENT,
                    ParentProcessId=2000,
                    ParentImage=r"D:\Training\DocumentReader.exe",
                    CommandLine="UnlistedViewer.exe sample.lab",
                ),
                system(
                    812,
                    3,
                    "02:11:20.000",
                    SourceIp=IP,
                    DestinationIp=TARGET,
                    Protocol="tcp",
                    SourcePort="51920",
                    DestinationPort="443",
                    Initiated="true",
                ),
                system(813, 11, "02:11:23.000", TargetFilename=r"D:\Training\sample.lab"),
            ],
        ),
        ("conn", "conn", SENSOR, "02:12:00", [prev, conn]),
    ]


def build(streams):
    files = {}
    pages = []
    for name, feed, source, received, rows in streams:
        raw = b"".join(canonical(row) + b"\n" for row in rows)
        filename = name + ".jsonl"
        files[filename] = raw
        meta = dict(
            file=filename,
            feed=feed,
            source=source,
            zone=ZONE,
            generation=name,
            received=utc(received),
            sha256=digest(raw),
        )
        if feed == "sysmon":
            meta.update(computer="LAPTOP-15.lab.invalid", endpoint=ENDPOINT, network_enabled=True)
        pages.append(meta)
    catalog = dict(version=VERSION, files=pages, public_egress="192.0.2.64")
    return catalog, files


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    directory = ROOT / "fixtures/endpoint"
    meta, files = build(feeds())
    paths = {directory / name: raw for name, raw in files.items()}
    paths[ROOT / "config/endpoint.json"] = (
        json.dumps(meta, indent=2, sort_keys=True) + "\n"
    ).encode()
    if not args.check:
        directory.mkdir(parents=True, exist_ok=True)
        for path, raw in paths.items():
            path.write_bytes(raw)
    if any(path.read_bytes() != raw for path, raw in paths.items()) or set(directory.iterdir()) != {
        directory / name for name in files
    }:
        raise SystemExit("Endpoint fixtures differ")
    print("Verified seven synthetic export files including rotated connection records")


if __name__ == "__main__":
    main()
