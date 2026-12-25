"""Input boundaries for synthetic evidence."""

import hashlib
import json
from pathlib import Path

import pytest

from app.bundle import MAX_FILE, MAX_MANIFEST, MAX_RECORD, Problem, load, parse_record

FIXTURES = (
    Path("/bundles")
    if Path("/bundles").is_dir()
    else Path(__file__).resolve().parents[2] / "fixtures/public"
)
KEY = "3d28ef10c64185bb"


def stage(root: Path, raw: bytes | None = None, **changes: object) -> Path:
    directory = root / KEY
    directory.mkdir(exist_ok=True)
    manifest = json.loads((FIXTURES / KEY / "manifest.json").read_bytes())
    if raw is None:
        raw = (FIXTURES / KEY / "events.jsonl").read_bytes()
    manifest["files"][0].update(count=len(raw.splitlines()), sha256=hashlib.sha256(raw).hexdigest())
    manifest["files"][0].update(changes)
    (directory / "manifest.json").write_text(json.dumps(manifest), encoding="utf8")
    (directory / "events.jsonl").write_bytes(raw)
    return directory


@pytest.mark.parametrize(
    "key", ["..", "../" + KEY, "/tmp", "C:\\secret", KEY + "/.", KEY + "\n", KEY.upper()]
)
def test_invalid_selection(tmp_path: Path, key: str) -> None:
    stage(tmp_path)
    with pytest.raises(Problem):
        load(tmp_path, key)


def test_bounds(tmp_path: Path) -> None:
    for changes in (
        {"path": "../events.jsonl"},
        {"path": "events.csv"},
        {"count": 1},
        {"sha256": "0" * 64},
    ):
        stage(tmp_path, **changes)
        with pytest.raises(Problem):
            load(tmp_path, KEY)
    for raw in (b"x" * (MAX_FILE + 1), b"{}\n" * 1001):
        stage(tmp_path, raw)
        with pytest.raises(Problem):
            load(tmp_path, KEY)
    directory = stage(tmp_path)
    (directory / "unexpected").touch()
    with pytest.raises(Problem):
        load(tmp_path, KEY)
    (directory / "unexpected").unlink()
    (directory / "manifest.json").write_bytes(b" " * (MAX_MANIFEST + 1))
    with pytest.raises(Problem):
        load(tmp_path, KEY)


def test_linked_input(tmp_path: Path) -> None:
    directory = stage(tmp_path)
    stream = directory / "events.jsonl"
    elsewhere = tmp_path / "other"
    stream.rename(elsewhere)
    stream.hardlink_to(elsewhere)
    with pytest.raises(Problem):
        load(tmp_path, KEY)
    stream.unlink()
    try:
        stream.symlink_to(elsewhere)
    except OSError:
        pytest.skip("Host does not allow symlinks")
    with pytest.raises(Problem):
        load(tmp_path, KEY)
    directory.rename(tmp_path / "outside")
    directory.symlink_to(tmp_path / "outside", target_is_directory=True)
    with pytest.raises(Problem):
        load(tmp_path, KEY)


@pytest.mark.parametrize(
    "raw",
    [
        b"{",
        b"\xff",
        b"[]",
        b'{"x":1,"x":2}',
        b"[" * 10000 + b"]" * 10000,
        b"x" * (MAX_RECORD + 1),
        b"NaN",
    ],
)
def test_bad_record(raw: bytes) -> None:
    with pytest.raises(Problem):
        parse_record(raw)
