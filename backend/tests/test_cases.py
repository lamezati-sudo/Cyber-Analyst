"""PostgreSQL-to-investigation checks without mounting the grading keys."""

import json
import random
from datetime import datetime, timedelta
from pathlib import Path
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from test_bundle import FIXTURES

from app.bundle import Problem, digest, load
from app.cases import investigate, render
from app.cli import stable_id
from app.database import memberships
from app.importer import Actor, ingest, inspect
from app.storage_v2 import analyses, entities, observations, references, relationships

NORTH = Actor(stable_id("north"), stable_id("NovaBank Lab"))
SOUTH = Actor(stable_id("south"), stable_id("Harbor Lab"))
FIRST = "afa2e416834b5d60"


@pytest.mark.parametrize("seed", [19, 47, 103])
@pytest.mark.parametrize("key", [FIRST, "569fc6a88dab3247", "cc7da5962140f2ae", "3d28ef10c64185bb"])
def test_randomized_replay(db: sa.Engine, tmp_path: Path, seed: int, key: str) -> None:
    """Compare three new dates, renamed IDs, skewed arrivals and background noise."""
    original = load(FIXTURES, key)
    baseline = investigate(db, NORTH, UUID(ingest(db, NORTH, original)["dataset_id"]), None)
    rng = random.Random(seed + int(key, 16))
    delta = timedelta(days=rng.randint(30, 900), seconds=rng.randint(0, 86400))

    def shifted(value: str) -> str:
        return (datetime.fromisoformat(value) + delta).isoformat().replace("+00:00", "Z")

    def token() -> str:
        return f"{rng.getrandbits(64):016x}"

    manifest = json.loads(original.manifest)
    new_key = token()
    manifest["dataset_id"] = new_key
    for interval in manifest["coverage"]:
        for field in ("start", "end"):
            interval[field] = shifted(interval[field])
    renamed: dict[str, str] = {}
    records = []
    for raw in original.lines:
        row = json.loads(raw)
        for owner in (row, row["data"]):
            for field in ("event_time", "available_at", "valid_from", "valid_to"):
                if owner.get(field):
                    owner[field] = shifted(owner[field])
            for field in ("id", "sdk_request_id", "request_id", "edge_id", "interaction_id"):
                if field in owner:
                    owner[field] = renamed.setdefault(owner[field], token())
        records.append(row)
    cloud = next(row for row in records if row["source"] == "cloudtrail")
    noise = dict(
        cloud,
        id=token(),
        data={**cloud["data"], "bucket": "backups", "outcome": "unknown", "request_id": token()},
    )
    records.append(noise)
    rng.shuffle(records)
    stream = b"".join(json.dumps(row).encode() + b"\n" for row in records)
    manifest["files"][0].update(count=len(records), sha256=digest(stream))
    path = tmp_path / new_key
    path.mkdir()
    (path / "manifest.json").write_text(json.dumps(manifest))
    (path / "events.jsonl").write_bytes(stream)
    delivery = ingest(db, NORTH, load(tmp_path, new_key), batch_size=rng.randrange(1, 5))
    assert delivery["accepted"] == len(records)
    for i, point in enumerate(baseline):
        report = investigate(db, NORTH, UUID(delivery["dataset_id"]), shifted(point["as_of"]))[0]
        assert report["reason"] == point["reason"]
        assert report["decision"] == point["decision"]
        expected_ids = {renamed[item["source_id"]] for item in point["evidence"]}
        assert {item["source_id"] for item in report["evidence"]} == expected_ids | (
            {noise["id"]} if i else set()
        )
        for name in (
            "linked_reads",
            "linked_attempts",
            "escalations",
            "denied_attempts",
            "successful_reads",
        ):
            assert report["counts"][name] == point["counts"][name]
        assert report["claims"].keys() == point["claims"].keys()
        for name, refs in point["claims"].items():
            assert set(report["claims"][name]) == {
                p + "/" + renamed[s] for p, s in (r.split("/") for r in refs)
            }


@pytest.mark.parametrize(
    "key,reason",
    [
        (FIRST, "matched_success"),
        ("569fc6a88dab3247", "request_id_mismatch"),
        ("cc7da5962140f2ae", "blocked_at_edge"),
        ("3d28ef10c64185bb", "matched_denial"),
    ],
)
def test_end_to_end(db: sa.Engine, key: str, reason: str) -> None:
    result = ingest(db, NORTH, load(FIXTURES, key))
    dataset = UUID(result["dataset_id"])
    reports = investigate(db, NORTH, dataset, None)
    assert reports == investigate(db, NORTH, dataset, None)
    early, middle, final = reports
    assert len(early["evidence"]) == 3 and len(middle["evidence"]) == 4
    assert final["reason"] == reason
    assert final["counts"]["escalations"] == int(reason == "matched_success")
    assert "client_ip" not in render(reports)
    assert final["next_record"] in render(reports)
    for report in reports:
        refs = {item["ref"] for item in report["evidence"]}
        assert all(set(claim) <= refs for claim in report["claims"].values())
        for item in report["evidence"]:
            assert (
                inspect(db, NORTH, dataset, UUID(item["raw_reference"]))["source"] == item["source"]
            )
        assert all(set(link["evidence"]) <= refs for link in report["links"])
    with db.connect() as conn:
        assert (
            conn.scalar(
                sa.select(sa.func.count())
                .select_from(analyses)
                .where(analyses.c.dataset_id == dataset)
            )
            == 5  # Includes the two earlier deployment and inventory arrivals.
        )
        analysis = UUID(final["analysis_id"])
        for table, expected in (
            (observations, len(final["evidence"])),
            (relationships, len(final["links"])),
            (references, sum(len(link["evidence"]) for link in final["links"])),
        ):
            assert (
                conn.scalar(
                    sa.select(sa.func.count())
                    .select_from(table)
                    .where(table.c.analysis_id == analysis)
                )
                == expected
            )
        policy = conn.execute(
            sa.select(analyses.c.policy).where(analyses.c.id == analysis)
        ).scalar_one()
        assert policy["route_policy"]["route"] == "/summary"
        assert any(
            i["name"] == "ix_scoped_identifier" for i in sa.inspect(conn).get_indexes(entities.name)
        )


def test_authorization_and_snapshot_isolation(db: sa.Engine) -> None:
    dataset = UUID(ingest(db, NORTH, load(FIXTURES, FIRST))["dataset_id"])
    with pytest.raises(Problem):
        investigate(db, SOUTH, dataset, None)
    with pytest.raises(Problem):
        investigate(db, NORTH, uuid4(), None)
    with pytest.raises(Problem):
        investigate(db, NORTH, dataset, "2027-01-04T10:08:00")
    before = investigate(db, NORTH, dataset, "2027-01-04T10:07:59.999999Z")[0]
    assert before["reason"] == "awaiting_trace"
    final = investigate(db, NORTH, dataset, "2027-01-04T05:08:00-05:00")[0]
    assert final["reason"] == "matched_success"
    assert before == investigate(db, NORTH, dataset, before["as_of"])[0]
    with db.begin() as conn:
        conn.execute(
            memberships.update().where(memberships.c.user_id == NORTH.user).values(role="reader")
        )
    try:
        with pytest.raises(Problem):
            investigate(db, NORTH, dataset, None)
    finally:
        with db.begin() as conn:
            conn.execute(
                memberships.update()
                .where(memberships.c.user_id == NORTH.user)
                .values(role="analyst")
            )
    with db.connect() as conn, pytest.raises(sa.exc.IntegrityError):
        conn.execute(
            references.update()
            .where(references.c.analysis_id == UUID(final["analysis_id"]))
            .values(organization_id=SOUTH.organization)
        )
