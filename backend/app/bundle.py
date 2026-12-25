"""Bounded, offline bundle-v1 inputs. Only the operator selects the root."""

import hashlib
import json
import os
import re
import stat
import sys
from dataclasses import dataclass
from datetime import UTC, datetime
from functools import lru_cache
from ipaddress import IPv4Address
from pathlib import Path
from typing import Any

from jsonschema import Draft202012Validator

MAX_MANIFEST = 64 * 1024
MAX_FILE = 4 * 1024 * 1024
MAX_RECORD = 64 * 1024
MAX_RECORDS = 1000
MAX_DEPTH = 12
MAX_BATCH = 100
FILES = {"manifest.json", "events.jsonl"}
TIME = re.compile(
    r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?(?:Z|[+-](?:[01][0-9]|2[0-3]):[0-5][0-9])"
)
LABEL = re.compile(
    r"(?:^|[^a-z0-9])(?:[wp]0?\d{1,2}|case[ _-]*\d+|answer|expected|label|ground[ _-]?truth|verdict|required|forbidden)(?:$|[^a-z0-9])",
    re.I,
)


class Problem(ValueError):
    """Messages are constants selected by the application."""


@dataclass(frozen=True)
class Bundle:
    key: str
    manifest: bytes
    lines: list[bytes]
    coverage: list[dict[str, str]]


def digest(raw: bytes) -> str:
    return hashlib.sha256(raw).hexdigest()


def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise Problem("Remove repeated JSON fields")
    return obj


def invalid_number(_: str) -> None:
    raise Problem("Use finite JSON values")


def decode(raw: bytes) -> dict[str, Any]:
    depth = 0
    quoted = escaped = False
    for ch in raw:
        if escaped:
            escaped = False
        elif quoted and ch == 92:
            escaped = True
        elif ch == 34:
            quoted = not quoted
        elif not quoted:
            if ch in (91, 123):
                depth += 1
                if depth > MAX_DEPTH:
                    raise Problem("Reduce JSON nesting to 12 levels")
            elif ch in (93, 125):
                depth -= 1
    try:
        obj = json.loads(
            raw.decode("utf-8"), object_pairs_hook=unique, parse_constant=invalid_number
        )
        if not isinstance(obj, dict):
            raise Problem("Expected a JSON object")
        # Reject unpaired Unicode surrogates, NUL and non-finite values before JSONB.
        text = json.dumps(obj, ensure_ascii=False, allow_nan=False)
        text.encode("utf-8")
        if "\\u0000" in text:
            raise Problem("Remove NUL characters")
        return obj
    except Problem:
        raise
    except (ValueError, RecursionError, OverflowError):
        raise Problem("Check UTF-8 and JSON syntax") from None


@lru_cache
def validator(kind: str) -> Draft202012Validator:
    folder = (
        Path(os.environ["SCHEMA_DIR"])
        if "SCHEMA_DIR" in os.environ
        else Path(__file__).resolve().parents[2] / "schemas/v1"
    )
    schema = json.loads((folder / f"{kind}.schema.json").read_bytes())
    return Draft202012Validator(schema)


def instant(value: str) -> datetime:
    if isinstance(value, str) and TIME.fullmatch(value):
        try:
            return datetime.fromisoformat(value).astimezone(UTC)
        except (OverflowError, ValueError):
            pass
    raise Problem("Use a valid timestamp with an explicit UTC offset")


def parse_record(raw: bytes) -> dict[str, Any]:
    if len(raw) > MAX_RECORD:
        raise Problem("Reduce record to 64 KiB including terminator")
    row = decode(raw)
    if not isinstance(row.get("data"), dict) or not row.get("id"):
        raise Problem("Supply event data and a source ID")
    data = row["data"]
    # Validate an equivalent canonical view, keeping the exact submitted text.
    view = {**row, "data": dict(data)}
    for owner, keys in (
        (view, ("event_time", "available_at")),
        (view["data"], ("valid_from", "valid_to")),
    ):
        for key in keys:
            if owner.get(key) is not None:
                owner[key] = (
                    instant(owner[key]).isoformat(timespec="seconds").replace("+00:00", "Z")
                )
    if not validator("event").is_valid(view):
        raise Problem("Check event-v1 fields and approved producer")
    if any(
        isinstance(v, str) and (any(ord(c) < 32 for c in v) or LABEL.search(v))
        for v in [row["id"], *data.values()]
    ):
        raise Problem("Remove control characters or reserved labels")
    if instant(row["available_at"]) < instant(row["event_time"]):
        raise Problem("Availability precedes event time")
    if (
        row["source"] == "deployment"
        and data["valid_to"] is not None
        and instant(data["valid_from"]) >= instant(data["valid_to"])
    ):
        raise Problem("Correct the deployment interval")
    if row["source"] == "waf":
        try:
            IPv4Address(data["client_ip"])
        except ValueError:
            raise Problem("Check synthetic IPv4 address") from None
        if (data["rule_action"], data["decision"]) not in {("COUNT", "ALLOW"), ("BLOCK", "BLOCK")}:
            raise Problem("Check firewall decision against the synthetic policy")
    return row


def snapshot(directory: Path) -> tuple[bytes, bytes]:
    if directory.is_symlink() or directory.is_junction() or not directory.is_dir():
        raise Problem("Choose an ordinary bundle directory")
    fd = None
    if sys.platform != "win32":
        fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        seen = set()
        with os.scandir(fd if fd is not None else directory) as entries:
            for entry in entries:
                if entry.name not in FILES:
                    raise Problem("Keep only manifest.json and events.jsonl")
                seen.add(entry.name)
        if seen != FILES:
            raise Problem("Provide manifest.json and events.jsonl")

        def read(name: str, limit: int) -> bytes:
            path = directory / name
            if sys.platform != "win32":
                handle = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
            else:
                if path.is_symlink() or path.is_junction() or not path.is_file():
                    raise Problem("Use regular files without links")
                handle = os.open(path, os.O_RDONLY | os.O_BINARY)
            with os.fdopen(handle, "rb") as stream:
                info = os.fstat(stream.fileno())
                if not stat.S_ISREG(info.st_mode) or info.st_nlink != 1:
                    raise Problem("Use regular files without links")
                raw = stream.read(limit + 1)
            if len(raw) > limit:
                raise Problem("Limit manifest to 64 KiB and stream to 4 MiB")
            return raw

        return read("manifest.json", MAX_MANIFEST), read("events.jsonl", MAX_FILE)
    finally:
        if fd is not None:
            os.close(fd)


def load(root: Path, key: str) -> Bundle:
    if not re.fullmatch("[a-f0-9]{16}", key):
        raise Problem("Choose a 16-character lowercase hexadecimal bundle ID")
    try:
        manifest, stream = snapshot(root / key)
    except OSError:
        raise Problem("Check bundle path, file types and read permissions") from None
    obj = decode(manifest)
    if not validator("manifest").is_valid(obj) or obj["dataset_id"] != key:
        raise Problem("Check bundle-v1 manifest, dataset ID and file list")
    entry = obj["files"][0]
    count = stream.count(b"\n") + int(bool(stream) and not stream.endswith(b"\n"))
    if not 1 <= count <= MAX_RECORDS or entry["count"] != count or type(entry["count"]) is not int:
        raise Problem("Check the line count and 1000-record limit")
    if entry["sha256"] != digest(stream):
        raise Problem("Verify the events file digest before importing")
    for interval in obj["coverage"]:
        if instant(interval["start"]) >= instant(interval["end"]) or "\n" in interval["bucket"]:
            raise Problem("Correct the manifest coverage interval")
    lines = stream.split(b"\n")
    if lines[-1] == b"":
        lines.pop()
    return Bundle(
        key,
        manifest,
        [
            line + b"\n" if i < count - 1 or stream.endswith(b"\n") else line
            for i, line in enumerate(lines)
        ],
        obj["coverage"],
    )
