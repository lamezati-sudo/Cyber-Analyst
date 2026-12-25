"""Exercise the actual PostgreSQL transaction boundaries and source identities."""

import base64
import json
from collections.abc import Iterator
from datetime import datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid5

import pytest
import sqlalchemy as sa
from conftest import PASSWORDS
from test_adapters import EXTENDED, NATIVE, SAMPLES
from test_bundle import FIXTURES, KEY, stage

from app import importer
from app.bundle import MAX_RECORD, Problem, digest, load
from app.cli import stable_id
from app.database import memberships
from app.importer import Actor, authenticate, ingest, inspect
from app.storage_v1 import coverage, deployments, events, normalized, quarantine, runs

NORTH = Actor(stable_id("north"), stable_id("NovaBank Lab"))
SOUTH = Actor(stable_id("south"), stable_id("Harbor Lab"))
DATASET = uuid5(importer.INTEGRATION, KEY)


@pytest.fixture(autouse=True)
def isolate(db: sa.Engine) -> Iterator[None]:
    with db.begin() as conn:
        conn.execute(sa.text("TRUNCATE import_runs CASCADE"))
        for actor, role in ((NORTH, "analyst"), (SOUTH, "reader")):
            conn.execute(
                memberships.update().where(memberships.c.user_id == actor.user).values(role=role)
            )
    yield


def count(db: sa.Engine, table: sa.Table) -> int:
    with db.connect() as conn:
        return int(conn.scalar(sa.select(sa.func.count()).select_from(table)) or 0)


def test_replay_and_evidence_integrity(db: sa.Engine) -> None:
    bundle = load(FIXTURES, KEY)
    result = ingest(db, NORTH, bundle, 2)
    assert result["accepted"] == result["checkpoint"] == 6
    assert result["issues"] == []
    repeated = ingest(db, NORTH, bundle, 3)
    assert repeated["duplicate"] == 6 and repeated["accepted"] == 0
    assert count(db, events) == count(db, normalized) == 6
    assert count(db, coverage) == count(db, deployments) == 1
    assert count(db, runs) == 2
    with db.connect() as conn:
        stored = conn.execute(sa.select(events).order_by(events.c.line)).all()
        assert [row.content for row in stored] == bundle.lines
        assert all(row.digest == digest(row.content) for row in stored)
        first = conn.execute(sa.select(runs).where(runs.c.id == UUID(result["run_id"]))).one()
        assert first.manifest == bundle.manifest and first.manifest_digest == digest(
            bundle.manifest
        )
        assert first.finished_at is not None
        assert set(conn.scalars(sa.select(normalized.c.parser_version))) == {importer.VERSION}
        assert set(conn.scalars(sa.select(normalized.c.normalization_version))) == {"1"}
    safe = inspect(db, NORTH, DATASET, stored[0].id)
    assert "content_base64" not in safe and "data" not in safe
    raw = inspect(db, NORTH, DATASET, stored[0].id, True)
    assert base64.b64decode(raw["content_base64"]) == bundle.lines[0]


def test_conflicting_and_duplicate_lines(db: sa.Engine, tmp_path: Path) -> None:
    bundle = load(FIXTURES, KEY)
    cloud = next(line for line in bundle.lines if b'"source":"cloudtrail"' in line)
    changed = cloud.replace(b'"denied"', b'"success"')
    assert changed != cloud
    stage(tmp_path, cloud + cloud + changed)
    for attempt in range(2):
        result = ingest(db, NORTH, load(tmp_path, KEY))
        assert [result[k] for k in importer.COUNTERS] == [1 - attempt, 0, 1 + attempt, 1]
        issue = result["issues"][0]
        assert issue["line"] == 3
        conflict = inspect(db, NORTH, DATASET, UUID(issue["reference"]), True)
        assert conflict["original_reference"] == result["example_reference"]
        assert base64.b64decode(conflict["content_base64"]) == changed
    assert count(db, quarantine) == count(db, events) == count(db, normalized) == 1
    with db.connect() as conn:
        assert conn.scalar(sa.select(events.c.content)) == cloud
        assert conn.scalar(sa.select(normalized.c.outcome)) == "denied"


def test_quarantine_and_continuation(db: sa.Engine, tmp_path: Path) -> None:
    lines = load(FIXTURES, KEY).lines
    missing = json.loads(lines[0])
    del missing["id"]
    untrusted = json.loads(lines[2])
    untrusted["producer"] = "other"
    raw = [
        b'{"sensitive-marker":\n',
        json.dumps(missing).encode() + b"\n",
        b"x" * (MAX_RECORD + 1) + b"\n",
        b"\xff\n",
        json.dumps(untrusted).encode() + b"\n",
        b'{"data":{"x":1,"x":2}}\n',
        b"[" * 13 + b"]" * 13 + b"\n",
    ]
    stage(tmp_path, lines[0] + b"".join(raw) + b"".join(lines[1:]))
    report = ingest(db, NORTH, load(tmp_path, KEY), 2)
    assert report["rejected"] == len(raw) and report["accepted"] == 6
    assert "sensitive-marker" not in json.dumps(report)
    assert count(db, quarantine) == len(raw)
    for index, entry in enumerate(report["issues"]):
        assert entry["line"] == index + 2 and entry["reason"]
        detail = inspect(db, NORTH, DATASET, UUID(entry["reference"]), True)
        assert base64.b64decode(detail["content_base64"]) == raw[index]


def test_offsets_precision_and_invalid_chronology(db: sa.Engine, tmp_path: Path) -> None:
    row = json.loads(load(FIXTURES, KEY).lines[-1])
    row["event_time"] = "2027-01-04T07:03:02.123456-03:00"
    row["available_at"] = "2027-01-04T12:08:00+02:00"
    valid = json.dumps(row).encode()
    invalid = [
        dict(row, event_time=v)
        for v in (
            "2027-02-30T00:00:00Z",
            "2027-01-04T10:09:00Z",
            "2027-01-04T10:00:00",
            "2027-01-04T10:03:02+25:00",
        )
    ]
    stage(tmp_path, b"".join(json.dumps(i).encode() + b"\n" for i in invalid) + valid)
    report = ingest(db, NORTH, load(tmp_path, KEY))
    assert report["rejected"] == 4 and report["accepted"] == 1
    with db.connect() as conn:
        projected = conn.execute(sa.select(normalized)).one()
        assert projected.original_time == row["event_time"]
        assert projected.original_availability == row["available_at"]
        assert projected.event_time == datetime.fromisoformat("2027-01-04T10:03:02.123456Z")
        assert projected.available_at == datetime.fromisoformat("2027-01-04T10:08:00Z")
        assert projected.correlation_ids["sdk_request_id"] == row["data"]["sdk_request_id"]
        assert conn.scalar(sa.select(events.c.content)) == valid


def promote(db: sa.Engine, actor: Actor, role: str) -> None:
    with db.begin() as conn:
        conn.execute(
            memberships.update().where(memberships.c.user_id == actor.user).values(role=role)
        )


def test_role_checks_and_tenant_collision(db: sa.Engine) -> None:
    assert authenticate(db, "north", PASSWORDS["north"]) == NORTH
    with pytest.raises(Problem):
        authenticate(db, "north", "incorrect")
    with pytest.raises(Problem):
        authenticate(db, "south", PASSWORDS["south"])
    bundle = load(FIXTURES, KEY)
    ref = UUID(ingest(db, NORTH, bundle)["example_reference"])
    with pytest.raises(Problem):
        ingest(db, SOUTH, bundle)
    promote(db, SOUTH, "admin")
    assert ingest(db, SOUTH, bundle)["accepted"] == 6
    assert count(db, events) == 12
    with pytest.raises(Problem):
        inspect(db, SOUTH, DATASET, ref, True)
    promote(db, NORTH, "reader")
    with pytest.raises(Problem):
        inspect(db, NORTH, DATASET, ref, True)
    with pytest.raises(Problem):
        ingest(db, NORTH, bundle)
    with db.connect() as conn, pytest.raises(sa.exc.IntegrityError):
        conn.execute(
            normalized.update()
            .where(normalized.c.raw_id == ref)
            .values(organization_id=SOUTH.organization)
        )


def test_restart_matches_clean_run(
    db: sa.Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bundle = load(FIXTURES, KEY)
    real = importer.store_record

    def interrupt(*args: Any) -> str:
        result = real(*args)
        if args[4] == 4:
            raise KeyboardInterrupt
        return result

    with monkeypatch.context() as patch:
        patch.setattr(importer, "store_record", interrupt)
        with pytest.raises(KeyboardInterrupt):
            ingest(db, NORTH, bundle, 2)
    assert count(db, events) == count(db, normalized) == 2 and count(db, coverage) == 0
    with db.connect() as conn:
        pending = conn.execute(sa.select(runs)).one()
        assert pending.checkpoint == 2 and pending.finished_at is None
    health = importer.health(db, NORTH, DATASET)
    assert health["status"] == "incomplete_import" and health["checkpoint"] == 2
    stage(tmp_path, b"".join(reversed(bundle.lines)))
    with pytest.raises(Problem, match="Resume"):
        ingest(db, NORTH, load(tmp_path, KEY))
    resumed = ingest(db, NORTH, bundle, 3)
    assert resumed["accepted"] == 6 and resumed["duplicate"] == 0
    assert resumed["run_id"] == str(pending.id)
    promote(db, SOUTH, "analyst")
    ingest(db, SOUTH, bundle)
    with db.connect() as conn:

        def snapshot(actor: Actor) -> list[Any]:
            return list(
                conn.execute(
                    sa.select(
                        events.c.source_event_id,
                        events.c.digest,
                        events.c.content,
                        normalized.c.event_time,
                        normalized.c.available_at,
                        normalized.c.source_fields,
                        normalized.c.parser_version,
                    )
                    .select_from(events.join(normalized))
                    .where(events.c.organization_id == actor.organization)
                    .order_by(events.c.source_event_id)
                )
            )

        assert len(snapshot(NORTH)) == 6
        assert snapshot(NORTH) == snapshot(SOUTH)


@pytest.mark.parametrize("size", [0, -1, 101])
def test_bad_batch(db: sa.Engine, size: int) -> None:
    with pytest.raises(Problem):
        ingest(db, NORTH, load(FIXTURES, KEY), size)
    assert count(db, runs) == 0


def test_all_public_bundles(db: sa.Engine) -> None:
    for path in sorted(FIXTURES.iterdir()):
        bundle = load(FIXTURES, path.name)
        assert ingest(db, NORTH, bundle)["accepted"] == len(bundle.lines)
        assert ingest(db, NORTH, bundle)["duplicate"] == len(bundle.lines)
        dataset = uuid5(importer.INTEGRATION, path.name)
        refs = importer.references(db, NORTH, dataset)["records"]
        assert len(refs) == len(bundle.lines)
        for r in refs:
            info = inspect(db, NORTH, dataset, UUID(r["reference"]), True)
            assert base64.b64decode(info["content_base64"]) == bundle.lines[r["line"] - 1]
            assert len(info["projections"]) == 1


def test_native_custody_and_health(db: sa.Engine) -> None:
    bundle = load(SAMPLES, NATIVE)
    result = ingest(db, NORTH, bundle, 2)
    dataset = UUID(result["dataset_id"])
    assert result["accepted"] == 4
    assert ingest(db, NORTH, bundle)["duplicate"] == 4
    for row in importer.references(db, NORTH, dataset)["records"]:
        info = inspect(db, NORTH, dataset, UUID(row["reference"]), True)
        assert base64.b64decode(info["content_base64"]) == bundle.lines[info["line"] - 1]
        assert info["projections"][0]["parser_version"] == "s3-v1.0"
        if info["line"] == 3:
            assert "missing_request_id" in info["projections"][0]["warnings"]
    status = importer.health(db, NORTH, dataset)
    assert status["status"] == "complete" and status["duplicate"] == 4 and status["checkpoint"] == 4
    by_source = {item["source"]: item for item in status["sources"]}
    assert by_source["cloudtrail"]["observations"] == 3
    assert by_source["s3_management"]["observations"] == 1
    assert by_source["s3_management"]["collection"] == "unknown_collection"
    assert by_source["cloudtrail"]["simulated_lag_seconds"] == 299
    scopes = {s["scope"]: s["status"] for s in by_source["cloudtrail"]["intervals"]}
    assert scopes == {
        "statements": "covered",
        "archive": "covered_empty",
        "unconfirmed": "unknown_collection",
    }
    assert "LABREQUEST" not in json.dumps(status)
    with pytest.raises(Problem):
        importer.health(db, SOUTH, dataset)
    promote(db, SOUTH, "admin")
    with pytest.raises(Problem):
        importer.health(db, SOUTH, dataset)
    assert ingest(db, SOUTH, bundle)["accepted"] == 4
    assert importer.health(db, SOUTH, dataset)["duplicate"] == 0


def test_extended_observations(db: sa.Engine) -> None:
    bundle = load(SAMPLES, EXTENDED)
    result = ingest(db, NORTH, bundle)
    assert result["accepted"] == 3
    health = importer.health(db, NORTH, UUID(result["dataset_id"]))
    by_source = {item["source"]: item for item in health["sources"]}
    assert by_source["gateway"]["intervals"][0]["status"] == "unavailable"
    assert by_source["waf"]["intervals"][0]["status"] == "covered"
    with db.connect() as conn:
        edge = conn.execute(sa.select(normalized).where(normalized.c.category == "web")).one()
        assert edge.outcome == "BLOCK" and edge.source_fields["rule_actions"] == ["COUNT", "COUNT"]
        alert = conn.execute(sa.select(normalized).where(normalized.c.category == "alert")).one()
        assert alert.source_fields["severity"] == "high"
        assert alert.correlation_ids == {}


@pytest.mark.parametrize("key,empty", [(EXTENDED, b""), (NATIVE, b'{"Records":[]}')])
def test_coverage_only_delivery(db: sa.Engine, tmp_path: Path, key: str, empty: bytes) -> None:
    path = tmp_path / key
    path.mkdir()
    obj = json.loads((SAMPLES / key / "manifest.json").read_bytes())
    file = obj["files"][0]
    file.update(count=0, sha256=digest(empty))
    (path / file["path"]).write_bytes(empty)
    (path / "manifest.json").write_text(json.dumps(obj))
    for _ in range(2):
        result = ingest(db, NORTH, load(tmp_path, key))
        assert result["checkpoint"] == 0 and result["example_reference"] is None
        health = importer.health(db, NORTH, UUID(result["dataset_id"]))
        assert health["status"] == "complete" and "covered_empty" in json.dumps(health)
        assert count(db, events) == 0 and count(db, coverage) == len(obj["coverage"])
    obj["coverage"] = []
    (path / "manifest.json").write_text(json.dumps(obj))
    with pytest.raises(Problem):
        load(tmp_path, key)


def test_coverage_cutoff_and_contradiction(db: sa.Engine, tmp_path: Path) -> None:
    folder = stage(tmp_path)
    manifest = json.loads((folder / "manifest.json").read_bytes())
    declaration = manifest["coverage"][0]
    cloud = next(json.loads(r) for r in load(FIXTURES, KEY).lines if b'"source":"cloudtrail"' in r)
    cut = cloud["event_time"]
    manifest["coverage"] = [dict(declaration, end=cut), dict(declaration, start=cut)]
    (folder / "manifest.json").write_text(json.dumps(manifest))
    ingest(db, NORTH, load(tmp_path, KEY))

    def intervals() -> list[dict[str, Any]]:
        report = importer.health(db, NORTH, DATASET)
        return list(next(i for i in report["sources"] if i["source"] == "cloudtrail")["intervals"])

    assert [i["observations"] for i in intervals()] == [0, 1]
    manifest["coverage"].append(dict(declaration, status="unknown"))
    (folder / "manifest.json").write_text(json.dumps(manifest))
    ingest(db, NORTH, load(tmp_path, KEY))
    assert {i["status"] for i in intervals()} == {"conflicting_coverage"}


def test_failed_and_partial_import_do_not_imply_empty_coverage(
    db: sa.Engine, tmp_path: Path
) -> None:
    for status, extra in (("import_failed", b""), ("partial_import", load(FIXTURES, KEY).lines[0])):
        stage(tmp_path, b'{"secret-marker":true}\n' + extra)
        ingest(db, NORTH, load(tmp_path, KEY))
        report = importer.health(db, NORTH, DATASET)
        assert report["status"] == status and report["rejected"] == 1
        assert "covered_empty" not in json.dumps(report)
        assert "secret-marker" not in json.dumps(report)


def test_reprojection_and_integrity(db: sa.Engine, monkeypatch: pytest.MonkeyPatch) -> None:
    bundle = load(FIXTURES, KEY)
    ref = UUID(ingest(db, NORTH, bundle)["example_reference"])
    monkeypatch.setattr(importer, "VERSION", "lab-updated")
    for _ in range(2):
        assert ingest(db, NORTH, bundle)["duplicate"] == 6
    assert count(db, events) == 6 and count(db, normalized) == 12
    assert count(db, deployments) == 2
    assert len(inspect(db, NORTH, DATASET, ref)["projections"]) == 2
    with db.begin() as conn:
        conn.execute(events.update().where(events.c.id == ref).values(content=b"unverified"))
    with pytest.raises(Problem, match="integrity"):
        inspect(db, NORTH, DATASET, ref, True)


def test_reference_pagination_and_revocation(db: sa.Engine, tmp_path: Path) -> None:
    record = json.loads(load(FIXTURES, KEY).lines[0])
    stage(
        tmp_path,
        b"".join(
            json.dumps(dict(record, id=f"{index:016x}")).encode() + b"\n" for index in range(101)
        ),
    )
    assert ingest(db, NORTH, load(tmp_path, KEY), 100)["accepted"] == 101
    first = importer.references(db, NORTH, DATASET)
    second = importer.references(db, NORTH, DATASET, UUID(first["next_after"]))
    assert len(first["records"]) == 100 and len(second["records"]) == 1
    assert len({r["reference"] for r in first["records"] + second["records"]}) == 101
    assert second["next_after"] is None
    promote(db, SOUTH, "analyst")
    assert importer.references(db, SOUTH, DATASET)["records"] == []
    with db.begin() as conn:
        conn.execute(memberships.delete().where(memberships.c.user_id == NORTH.user))
    try:
        with pytest.raises(Problem):
            importer.references(db, NORTH, DATASET)
    finally:
        with db.begin() as conn:
            conn.execute(
                memberships.insert().values(
                    user_id=NORTH.user, organization_id=NORTH.organization, role="analyst"
                )
            )
