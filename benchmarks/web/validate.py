"""Validate the prepared lab contracts. No cloud calls or inference engine."""

from __future__ import annotations

import hashlib
import json
import re
import sys
from datetime import datetime
from functools import lru_cache
from ipaddress import IPv4Address
from pathlib import Path

from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[2]
PUBLIC = ROOT / "fixtures/public"
EXPECTED = ROOT / "benchmarks/web/expected"
POLICY = ROOT / "config/lab-policy.json"
SCHEMAS = ROOT / "schemas/v1"


class ContractError(ValueError):
    """A safe error about a contract location, never a raw payload."""


def require(condition, message):
    if not condition:
        raise ContractError(message)


def read(path: Path, limit=64 * 1024):
    require(not path.is_symlink() and path.is_file(), "Missing or linked file")
    with path.open("rb") as stream:
        data = stream.read(limit + 1)
    require(len(data) <= limit, "File exceeds the lab size limit")
    return data


def unique_fields(pairs):
    obj = dict(pairs)
    require(len(obj) == len(pairs), "Duplicate JSON field")
    return obj


def parse(raw):
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=unique_fields)
    except (ValueError, RecursionError):
        raise ContractError("Invalid UTF-8 JSON or repeated field") from None


@lru_cache
def validator(kind):
    schema = parse(read(SCHEMAS / f"{kind}.schema.json"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def check(kind, obj):
    error = next(validator(kind).iter_errors(obj), None)
    if error:
        raise ContractError(f"{kind} contract failed at {error.json_path} ({error.validator})")


@lru_cache
def label_pattern():
    # Use the vocabulary in the schema, never the answer files for individual cases.
    codes = set()

    def collect(node):
        if isinstance(node, dict):
            codes.update(node.get("enum", []))
            for child in node.values():
                collect(child)
        elif isinstance(node, list):
            for child in node:
                collect(child)

    collect(validator("expected").schema)
    terms = "|".join(re.escape(term) for term in sorted(codes))
    return re.compile(
        r"(?:^|[^a-z0-9])(?:[wp]0?\d{1,2}|case[ _-]*\d+|answer|expected|label|"
        rf"ground[ _-]?truth|verdict|required|forbidden|{terms})(?:$|[^a-z0-9])",
        re.IGNORECASE,
    )


def instant(text):
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        raise ContractError("Invalid UTC calendar timestamp") from None


def check_record(row):
    check("event", row)
    require(instant(row["event_time"]) <= instant(row["available_at"]),
            "Availability precedes the observation")
    data = row["data"]
    for value in data.values():
        if isinstance(value, str):
            require(not label_pattern().search(value) and not any(ord(c) < 32 for c in value),
                    "Answer label or control character in evidence")
    if row["source"] == "deployment":
        start = instant(data["valid_from"])
        if data["valid_to"] is not None:
            require(start < instant(data["valid_to"]), "Invalid deployment interval")
    if row["source"] == "waf":
        try:
            IPv4Address(data["client_ip"])
        except ValueError:
            raise ContractError("Invalid synthetic IP") from None
        require((data["rule_action"], data["decision"]) in
                {("COUNT", "ALLOW"), ("BLOCK", "BLOCK")}, "Unsupported lab edge policy")


def matching(rows, criteria, keys):
    return [r for r in rows if all(r["data"][key] == criteria[key] for key in keys)]


def check_references(rows, coverage):
    """Validate lab referential integrity. A different SDK request ID is legitimate."""
    groups = {}
    for row in rows:
        groups.setdefault(row["source"], []).append(row)
    require({"deployment", "inventory", "waf", "cloudtrail"} <= groups.keys(),
            "Missing base evidence family")
    gateways = groups.get("gateway", [])
    apps = groups.get("application", [])
    if any(w["data"]["decision"] == "ALLOW" for w in groups["waf"]):
        require(gateways and apps, "Incomplete final trace for the starter cases")
    for record in groups["inventory"]:
        require(matching(groups["deployment"], record["data"], ["digest"]),
                "Advisory references an unknown artifact")
    for record in gateways:
        mapping = record["data"]
        edge = matching(groups["waf"], mapping, ["service", "environment", "edge_id"])
        require(len(edge) == 1 and edge[0]["data"]["decision"] == "ALLOW",
                "Gateway has no unique allowed edge")
        when = edge[0]["event_time"]
        deployments = matching(groups["deployment"], mapping, ["service", "environment", "build"])
        active = [d for d in deployments if d["data"]["valid_from"] <= when and
                  (d["data"]["valid_to"] is None or when < d["data"]["valid_to"])]
        require(len(active) == 1, "Gateway lacks a unique active deployment")
        require(matching(apps, mapping, ["interaction_id", "service", "environment", "build"]),
                "Gateway lacks its application operation")
    for record in apps:
        gateway = matching(gateways, record["data"], ["interaction_id", "service", "environment", "build"])
        require(len(gateway) == 1, "Application lacks a unique gateway")
    for record in groups["cloudtrail"]:
        require(any(c["bucket"] == record["data"]["bucket"] and
                    c["start"] <= record["event_time"] < c["end"] and c["status"] == "covered"
                    for c in coverage), "Cloud event outside starter coverage")


def validate_bundle(folder: Path):
    require(folder.is_dir() and not folder.is_symlink(), "Invalid bundle directory")
    require({p.name for p in folder.iterdir()} == {"manifest.json", "events.jsonl"},
            "Expected exactly a manifest and an event stream")
    manifest = parse(read(folder / "manifest.json"))
    check("manifest", manifest)
    require(folder.name == manifest["dataset_id"], "Dataset directory mismatch")
    for interval in manifest["coverage"]:
        require(instant(interval["start"]) < instant(interval["end"]), "Invalid coverage interval")
        require(not label_pattern().search(interval["bucket"]), "Answer label in coverage")
    stream = read(folder / "events.jsonl", 2 * 1024 * 1024)
    file = manifest["files"][0]
    require(file["sha256"] == hashlib.sha256(stream).hexdigest(), "Event digest mismatch")
    require(stream.endswith(b"\n") and b"\r" not in stream, "Use LF-terminated events")
    lines = stream[:-1].split(b"\n")
    require(file["count"] == len(lines), "Manifest event count mismatch")
    rows = []
    seen = set()
    for n, raw in enumerate(lines, 1):
        try:
            require(0 < len(raw) <= 16384, "Invalid event size")
            row = parse(raw)
            check_record(row)
            require(row["id"] not in seen, "Duplicate event ID")
            seen.add(row["id"])
            rows.append(row)
        except ContractError as exc:
            raise ContractError(f"Line {n}: {exc}") from None
    check_references(rows, manifest["coverage"])
    return manifest, rows


def validate_suite(public: Path, expected: Path, policy: Path):
    settings = parse(read(policy))
    check("policy", settings)
    times = settings["cutoffs"]
    require(sorted(map(instant, times)) == list(map(instant, times)), "Unordered cutoffs")
    names = {f"W{i:02}" for i in range(1, 11)}
    require({p.name for p in expected.iterdir()} == {n + ".json" for n in names},
            "Expected exactly W01 through W10")
    datasets = set()
    for name in sorted(names):
        key = parse(read(expected / (name + ".json")))
        check("expected", key)
        require(key["case_id"] == name, "Answer filename mismatch")
        for point in key.get("checkpoints", [key]):
            require(set(point["required"]).isdisjoint(point["forbidden"]),
                    "Claim simultaneously required and forbidden")
        if key["status"] == "planned":
            continue
        dataset = key["dataset_id"]
        require(dataset not in datasets, "Reused dataset")
        datasets.add(dataset)
        _, rows = validate_bundle(public / dataset)
        require([p["as_of"] for p in key["checkpoints"]] == times, "Wrong cutoffs")
        for row in rows:
            require(row["available_at"] <= times[-1], "Record after final cutoff")
            if row["source"] == "gateway":
                require(row["producer"] in settings["trusted_gateway_producers"],
                        "Unapproved lab gateway")
        for point in key["checkpoints"]:
            visible = {r["id"] for r in rows if r["available_at"] <= point["as_of"]}
            require(set(point["evidence"]) == visible, f"{name}: incomplete, unknown or future reference")
    require({p.name for p in public.iterdir()} == datasets, "Unexpected public input")


if __name__ == "__main__":
    try:
        validate_suite(PUBLIC, EXPECTED, POLICY)
    except (ContractError, OSError) as exc:
        print(f"Validation failed: {exc}", file=sys.stderr)
        sys.exit(1)
    print("Valid: 4 synthetic bundles, 12 checkpoints, 6 planned scenarios.")
