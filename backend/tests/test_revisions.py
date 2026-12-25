"""Check immutable decision history against actual imported records."""

import json
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from test_adapters import SAMPLES
from test_cases import NORTH, SOUTH

from app import cases
from app.bundle import Problem, digest, load
from app.cases import investigate
from app.importer import ingest
from app.revisions import history, review
from app.storage_v3 import evidence, revisions

KEY = "b5e1304f0d93c671"
EARLY = "2027-01-04T10:07:00Z"
LINK = "2027-01-04T10:08:00Z"
LATE = "2027-01-04T10:09:00Z"


def imported(db: sa.Engine, tmp_path: Path, key: str, rows: list[dict[str, Any]]) -> UUID:
    manifest = json.loads(load(SAMPLES, KEY).manifest)
    manifest["dataset_id"] = key
    path = tmp_path / key
    path.mkdir(exist_ok=True)
    data = b"".join(json.dumps(row).encode() + b"\n" for row in rows)
    manifest["files"][0].update(count=len(rows), sha256=digest(data))
    (path / "events.jsonl").write_bytes(data)
    (path / "manifest.json").write_text(json.dumps(manifest))
    result = ingest(db, NORTH, load(tmp_path, key))
    assert not result["issues"]
    return UUID(result["dataset_id"])


def test_cold_replay_and_concurrent_retries(db: sa.Engine) -> None:
    dataset = UUID(ingest(db, NORTH, load(SAMPLES, KEY))["dataset_id"])

    def run(_: int) -> dict[str, Any]:
        return investigate(db, NORTH, dataset, LATE)[0]

    with ThreadPoolExecutor(max_workers=3) as pool:
        reports = list(pool.map(run, range(6)))
    assert all(report == reports[0] for report in reports)
    late = reports[0]
    assert late["reason"] == "conflicting_mapping"
    assert late["counts"]["successful_reads"] == 1 and late["counts"]["linked_reads"] == 0
    mappings = [link for link in late["links"] if link["kind"] == "edge_gateway"]
    assert len(mappings) == 2 and all(link["status"] == "conflicted" for link in mappings)
    catalog = history(db, NORTH, dataset)
    assert len(catalog["snapshots"]) == 6
    for item in reversed(catalog["snapshots"]):
        actual = investigate(db, NORTH, dataset, item["as_of"])[0]
        assert actual == review(db, NORTH, dataset, UUID(item["analysis_id"]), "replay")["report"]
    assert catalog == history(db, NORTH, dataset)
    linked = investigate(db, NORTH, dataset, LINK)[0]
    assert linked["reason"] == "matched_success"
    assert investigate(db, NORTH, dataset, EARLY)[0]["reason"] == "awaiting_trace"
    prior = investigate(db, NORTH, dataset, "2027-01-04T10:08:59.999999Z")[0]
    assert prior["claims"] == linked["claims"]
    assert catalog["revision_count"] == history(db, NORTH, dataset)["revision_count"]
    before, after = UUID(linked["analysis_id"]), UUID(late["analysis_id"])
    delta = review(db, NORTH, dataset, before, "diff", after)["claims"]
    assert [entry["after"]["kind"] for entry in delta["added"]] == ["conflict_visible"]
    assert not delta["changed"] and len(delta["removed"]) == 1
    assert {"app_handled", "cloud_read", "edge_allowed"} <= {
        v["before"]["kind"] for v in delta["unchanged"]
    }
    withdrawn = delta["removed"][0]
    assert withdrawn["before"]["kind"] == "web_read_linked"
    assert withdrawn["after"]["status"] == "withdrawn"
    assert withdrawn["after"]["conflicts"] == sorted(m["candidate"] for m in mappings)
    with db.connect() as conn:
        rows = conn.execute(
            sa.select(revisions)
            .where(revisions.c.claim_id == UUID(withdrawn["claim_id"]))
            .order_by(revisions.c.sequence)
        ).all()
        assert [r.sequence for r in rows] == [1, 2]
        assert rows[1].parent == 1 and rows[0].current == rows[1].previous == withdrawn["before"]
        assert rows[1].current == withdrawn["after"]
        assert (
            len(
                conn.execute(
                    sa.select(evidence).where(
                        evidence.c.analysis_id == after,
                        evidence.c.claim_id == rows[0].claim_id,
                        evidence.c.role == "conflicts",
                    )
                ).all()
            )
            == 2
        )
    with db.begin() as conn, pytest.raises(sa.exc.IntegrityError):
        conn.execute(
            evidence.update().where(evidence.c.analysis_id == after).values(raw_id=uuid4())
        )


def test_handoff_backfill_and_rule_change(
    db: sa.Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    rows = [json.loads(line) for line in load(SAMPLES, KEY).lines]
    key = uuid4().hex[:16]
    dataset = imported(db, tmp_path, key, rows[:-1])
    original = investigate(db, NORTH, dataset, LATE)[0]
    analysis = UUID(original["analysis_id"])
    first = review(db, NORTH, dataset, analysis, "note", note="Review the request.")
    copy = review(db, NORTH, dataset, analysis, "handoff")
    review(db, NORTH, dataset, analysis, "note", note="Follow up separately.")
    assert imported(db, tmp_path, key, rows) == dataset
    assert investigate(db, NORTH, dataset, LATE)[0]["reason"] == "conflicting_mapping"
    count = history(db, NORTH, dataset)["revision_count"]
    monkeypatch.setattr(cases, "RULE", "web-cloud-test")
    rerun = investigate(db, NORTH, dataset, None, rerun=analysis)[0]
    assert rerun["rule_version"] == "web-cloud-test"
    assert rerun["analysis_id"] != str(analysis) and rerun["claims"] == original["claims"]
    assert rerun["evidence"] == original["evidence"]
    assert history(db, NORTH, dataset)["revision_count"] == count
    policy = cases.configuration()
    policy["route_policy"]["bucket"] = "elsewhere"
    monkeypatch.setattr(cases, "configuration", lambda: policy)
    revised = investigate(db, NORTH, dataset, None, rerun=analysis)[0]
    assert revised["reason"] == "outside_route_policy" and original["reason"] == "matched_success"
    monkeypatch.setattr(cases, "evaluate", lambda *_: pytest.fail("Replay recomputed the case"))
    past = review(db, NORTH, dataset, analysis, "replay")
    assert past["report"] == original
    assert (
        past["finding_id"]
        == review(db, NORTH, dataset, UUID(revised["analysis_id"]), "replay")["finding_id"]
    )
    assert len(past["records"]) == 3
    handoff = next(r["content"] for r in past["records"] if r["kind"] == "handoff")
    assert handoff == copy["content"] and handoff["report"] == original
    assert [n["id"] for n in handoff["notes"]] == [first["id"]]
    for action in ("note", "replay", "diff", "handoff"):
        with pytest.raises(Problem):
            review(db, SOUTH, dataset, analysis, action, analysis, note="test")
    with pytest.raises(Problem):
        review(db, NORTH, dataset, analysis, "diff", uuid4())
    with pytest.raises(Problem):
        review(db, NORTH, dataset, analysis, "note", note="  ")


def test_supersession_and_reversal(db: sa.Engine, tmp_path: Path) -> None:
    rows = [json.loads(line) for line in load(SAMPLES, KEY).lines]
    original, contradiction = rows[-3], rows[-1]
    correction = {
        **original,
        "id": "0bcd54320bcd5432",
        "available_at": "2027-01-04T10:10:00Z",
        "schema_version": "event-v2",
        "data": {**original["data"], "supersedes": contradiction["id"]},
    }
    rows.append(correction)
    dataset = imported(db, tmp_path, uuid4().hex[:16], rows[::-1])
    final = investigate(db, NORTH, dataset, correction["available_at"])[0]
    assert final["reason"] == "matched_success"
    assert "web_link_withdrawn" not in final["claims"]
    assert any("superseded_mapping" in link["reasons"] for link in final["links"])
    earlier = investigate(db, NORTH, dataset, LATE)[0]
    assert earlier["reason"] == "conflicting_mapping"
    assert all(r["source_id"] != correction["id"] for r in earlier["evidence"])
    delta = review(
        db, NORTH, dataset, UUID(earlier["analysis_id"]), "diff", UUID(final["analysis_id"])
    )["claims"]
    assert [item["after"]["kind"] for item in delta["added"]] == ["web_read_linked"]
    saved = review(db, NORTH, dataset, UUID(final["analysis_id"]), "replay")
    assert saved["states"][delta["added"][0]["claim_id"]]["sequence"] == 3
    assert [
        s["sequence"] for s in saved["states"].values() if s["state"]["kind"] == "cloud_read"
    ] == [1]
