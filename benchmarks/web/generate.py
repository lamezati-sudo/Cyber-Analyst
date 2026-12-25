"""Generate the four synthetic web bundles using only Python's standard library.

From the project root:
    python benchmarks/web/generate.py           # write public fixtures
    python benchmarks/web/generate.py --check   # verify exact bytes without writing

Use --output DIR to reproduce the bundles in a separate directory. The case map
stays in this benchmark tool, outside the evidence consumed by the application.
"""

import argparse
import hashlib
import json
from pathlib import Path


PUBLIC = Path(__file__).resolve().parents[2] / "fixtures" / "public"
DATASETS = {
    "W01": "afa2e416834b5d60",
    "W02": "569fc6a88dab3247",
    "W03": "cc7da5962140f2ae",
    "W04": "3d28ef10c64185bb",
}


def _time(clock: str) -> str:
    return f"2027-01-04T{clock}Z"


def _event(event_id, source, producer, time, arrival, **data):
    return {
        "schema_version": "event-v1",
        "id": event_id,
        "source": source,
        "producer": producer,
        "event_time": _time(time),
        "available_at": _time(arrival),
        "data": data,
    }


def _events(case: str) -> list[dict]:
    # Reuse identities across isolated datasets so the contrast is observable
    # in the records alone. A dataset ID never participates in a source join.
    service = {"service": "portal", "environment": "lab"}
    build = "build-14"
    digest = hashlib.sha256(b"NovaBank Lab synthetic portal build 14").hexdigest()
    edge_id = "c6bf423c988a715c"
    interaction_id = "f4b212f2855c6371"
    request_id = "9c6c4f968bd23b25"
    operation = {
        "account": "demo-01",
        "region": "us-east-1",
        "role": "portal-reader",
        "action": "GetObject",
        "bucket": "statements",
        "key": "demo-07.pdf",
    }
    blocked = case == "W03"
    rows = [
        _event(
            "f3ca75d594298b2c", "deployment", "deploy-lab", "09:40:00", "09:40:00",
            **service, build=build, digest=digest,
            valid_from=_time("09:40:00"), valid_to=None,
        ),
        _event(
            "8ab83ca9b1c0ed0b", "inventory", "catalog-lab", "09:51:00", "09:51:00",
            digest=digest, component="PHP", advisory="LAB-2027-014", status="under_review",
        ),
        _event(
            "0c2dd2e1c94ab87b", "waf", "edge-lab", "10:03:00", "10:03:01",
            **service, edge_id=edge_id, route="/summary", client_ip="203.0.113.8",
            rule_action="BLOCK" if blocked else "COUNT",
            decision="BLOCK" if blocked else "ALLOW",
        ),
        _event(
            "cd39f80a60dde661", "cloudtrail", "cloud-lab", "10:03:02", "10:07:00",
            **operation, request_id=request_id,
            outcome="denied" if case == "W04" else "success",
        ),
    ]
    if not blocked:
        rows.extend([
            _event(
                "46aa6910136eab87", "gateway", "gateway-lab", "10:03:00", "10:08:00",
                **service, build=build, edge_id=edge_id, interaction_id=interaction_id,
            ),
            _event(
                "471bf23d095c612b", "application", "app-lab", "10:03:02", "10:08:00",
                **service, **operation, build=build, interaction_id=interaction_id,
                sdk_request_id="e8ba2ff2288fa34a" if case == "W02" else request_id,
            ),
        ])
    return rows


def event_bytes(rows: list[dict]) -> bytes:
    """Canonical UTF-8 JSON Lines with LF endings on every operating system."""
    return b"".join(
        json.dumps(row, sort_keys=True, separators=(",", ":"), allow_nan=False).encode("utf-8")
        + b"\n"
        for row in rows
    )


def bundles() -> dict[str, tuple[dict, list[dict]]]:
    result = {}
    for case, dataset_id in DATASETS.items():
        rows = _events(case)
        manifest = {
            "schema_version": "bundle-v1",
            "dataset_id": dataset_id,
            "clock": "simulated",
            "files": [{
                "path": "events.jsonl",
                "adapter": "lab-v1",
                "count": len(rows),
                "sha256": hashlib.sha256(event_bytes(rows)).hexdigest(),
            }],
            "coverage": [{
                "source": "cloudtrail",
                "start": _time("09:40:00"),
                "end": _time("10:09:00"),
                "status": "covered",
                "bucket": "statements",
            }],
        }
        result[case] = manifest, rows
    return result


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--output", type=Path, default=PUBLIC)
    parser.add_argument("--check", action="store_true", help="verify without writing")
    args = parser.parse_args()
    mismatches = 0
    for manifest, rows in bundles().values():
        folder = args.output / manifest["dataset_id"]
        files = {
            "events.jsonl": event_bytes(rows),
            "manifest.json": (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8"),
        }
        if not args.check:
            folder.mkdir(parents=True, exist_ok=True)
        for name, content in files.items():
            path = folder / name
            if args.check:
                if not path.is_file() or path.read_bytes() != content:
                    print(f"Missing or changed fixture: {path}")
                    mismatches += 1
            else:
                path.write_bytes(content)
    if mismatches:
        return 1
    print(f"{'Verified' if args.check else 'Generated'} {len(DATASETS)} bundles in {args.output}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
