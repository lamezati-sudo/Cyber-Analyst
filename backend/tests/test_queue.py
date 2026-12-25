"""Operator rules, supplemental evidence and local queue behavior."""

import json
from concurrent.futures import ThreadPoolExecutor
from datetime import timedelta
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from test_adapters import SAMPLES
from test_cases import NORTH, SOUTH
from test_links import NOW, POLICY, change, event
from test_revisions import imported

from app.bundle import Problem, instant, load
from app.cases import investigate
from app.database import memberships
from app.importer import ingest
from app.queue import queue, rules
from app.revisions import review
from app.storage_v4 import audit, items
from app.triage import approval, coverage_at, exposure

BUNDLES = {
    5: "37dfc29a45d1e806",
    6: "b5e1304f0d93c671",
    7: "e8c4513e19be057f",
    8: "d9c317e0afab22c1",
    9: "003984e7c92ab281",
    10: "862911cb15bcbf20",
}
AT = "2027-01-04T10:08:00Z"


def evidence(n: int) -> list[dict[str, Any]]:
    return [json.loads(line) for line in load(SAMPLES, BUNDLES[n]).lines]


def dataset(db: sa.Engine, n: int) -> UUID:
    return UUID(ingest(db, NORTH, load(SAMPLES, BUNDLES[n]))["dataset_id"])


def test_catalog_and_audit(db: sa.Engine) -> None:
    with db.connect() as conn:
        installed = rules(conn, NORTH)
        assert len(installed["rules"]) == 4
        for rule in installed["rules"].values():
            assert all(
                rule[field]
                for field in ("inputs", "exclusions", "priority", "configuration", "tests")
            )
    key = dataset(db, 5)
    report = investigate(db, NORTH, key, AT)[0]
    for cmd in ("note", "handoff"):
        review(db, NORTH, key, UUID(report["analysis_id"]), cmd, note="Follow up")
    with db.connect() as conn:
        logs = conn.execute(sa.select(audit).where(audit.c.dataset_id == key)).all()
        assert {r.action for r in logs} == {"note", "handoff", "queue_update"}
        assert all(
            r.actor == NORTH.user and r.created_at and len(r.content_digest) == 64 for r in logs
        )
        assert any(r.format == "handoff-json-v1" for r in logs)


@pytest.mark.parametrize(
    "n,reason,priority", [(5, "behavioral_alert", "critical"), (7, "cloud_first", "high")]
)
def test_independent_alerts(db: sa.Engine, n: int, reason: str, priority: str) -> None:
    key = dataset(db, n)
    early = investigate(db, NORTH, key, "2027-01-04T10:04:00Z")[0]
    assert early["reason"] == reason and early["counts"]["observed_attempts"] == 0
    assert len(early["evidence"]) == 1 and "case_opened" in early["claims"]
    assert "network_gap_visible" in early["claims"]
    current = queue(db, NORTH, key)
    assert current["cases"][0]["priority"] == priority
    late = investigate(db, NORTH, key, "2027-01-04T10:09:00Z")[0]
    assert late["source_alerts"] == early["source_alerts"] and queue(db, NORTH, key) == current
    assert "web_read_linked" not in late["claims"]


def test_approval_scope() -> None:
    cloud, alert, _ = evidence(8)
    a = event("source_alert", "id", **alert["data"])
    from dataclasses import replace

    a = replace(a, producer=alert["producer"])
    c = event("cloudtrail", "read", **cloud["data"])
    assert approval(a, [c], "NovaBank Lab", POLICY)
    for field in ("action", "account", "role", "region", "key", "bucket", "request_id", "outcome"):
        assert not approval(a, [change(c, **{field: "other"})], "NovaBank Lab", POLICY)
    assert not approval(a, [c, c], "NovaBank Lab", POLICY)
    assert not approval(a, [c], "Harbor Lab", POLICY)
    end = instant("2027-01-04T10:05:00Z")
    assert not approval(replace(a, time=end), [replace(c, time=end)], "NovaBank Lab", POLICY)


def test_overlap(db: sa.Engine) -> None:
    key = dataset(db, 8)
    with pytest.raises(Problem):
        queue(db, SOUTH, key)
    with db.begin() as conn:
        conn.execute(
            memberships.update().where(memberships.c.user_id == SOUTH.user).values(role="analyst")
        )
    try:
        with db.connect() as conn:
            assert not rules(conn, SOUTH)["rules"]["source_alert"]["configuration"]["approvals"]
        assert str(key) == ingest(db, SOUTH, load(SAMPLES, BUNDLES[8]))["dataset_id"]

        def run(_: int) -> dict[str, Any]:
            return investigate(db, NORTH, key, AT)[0]

        with ThreadPoolExecutor(max_workers=3) as pool:
            reports = list(pool.map(run, range(4)))
        assert all(r["reason"] == "approved_export" for r in reports)
        other = investigate(db, SOUTH, key, AT)[0]
        assert (
            other["reason"] == "cloud_first" and "approval_context_retained" not in other["claims"]
        )
        with pytest.raises(Problem):
            review(db, SOUTH, key, UUID(reports[0]["analysis_id"]), "replay")
        north, south = queue(db, NORTH, key), queue(db, SOUTH, key)
        assert north["updates"] == south["updates"] == 1
        assert north["cases"][0]["case_id"] != south["cases"][0]["case_id"]
        assert north["cases"][0]["priority"] == "high"
        assert north["cases"][0]["disposition"] == "review_approval"
        assert len(reports[0]["source_alerts"]) == 1
        assert ingest(db, NORTH, load(SAMPLES, BUNDLES[8]))["duplicate"] == 3
        investigate(db, NORTH, key, "2027-01-04T10:12:00Z")
        assert queue(db, NORTH, key) == north
        with db.begin() as conn, pytest.raises(sa.exc.IntegrityError):
            conn.execute(
                items.update().where(items.c.dataset_id == key).values(organization_id=uuid4())
            )
    finally:
        with db.begin() as conn:
            conn.execute(
                memberships.update()
                .where(memberships.c.user_id == SOUTH.user)
                .values(role="reader")
            )


@pytest.mark.parametrize("shared", [False, True])
def test_group_only_shared_activity(db: sa.Engine, tmp_path: Path, shared: bool) -> None:
    alert = evidence(5)[0]
    if shared:
        alert["data"]["activity_id"] = "cda871a32b9cfe06"
    later = {
        **alert,
        "id": "a5c10aa14b3cacb2",
        "available_at": AT,
        "data": {**alert["data"], "vendor_alert_id": "another", "severity": "low"},
    }
    key = imported(db, tmp_path, uuid4().hex[:16], [later, alert])
    report = investigate(db, NORTH, key, AT)[0]
    assert len(report["source_alerts"]) == 2
    entries = queue(db, NORTH, key)
    assert len(entries["cases"]) == (1 if shared else 2)
    if shared:
        assert (
            entries["cases"][0]["priority"] == "critical"
            and len(entries["cases"][0]["alerts"]) == 2
        )
    assert entries["updates"] == 2
    investigate(db, NORTH, key, "2027-01-04T10:04:00Z")
    assert queue(db, NORTH, key) == entries


def test_retired_build(db: sa.Engine) -> None:
    report = investigate(db, NORTH, dataset(db, 9), AT)[0]
    assert report["reason"] == "retired_build" and "retired_finding_separate" in report["claims"]
    assert "active_build_affected" not in report["claims"]
    old, new, advisory, edge, *_ = evidence(9)
    prior = event("deployment", "old", **old["data"])
    live = event("deployment", "new", **new["data"])
    inv = event("inventory", "item", **advisory["data"])
    request = event("waf", "req", **edge["data"])
    for deployments in (
        [prior],
        [live],
        [prior, change(live, digest=prior.value("digest"))],
        [prior, live, live],
    ):
        assert exposure(inv, deployments, [request])[0] == "exposure_review"


def test_exposure_only(db: sa.Engine, tmp_path: Path) -> None:
    key = imported(db, tmp_path, uuid4().hex[:16], [evidence(9)[2]])
    report = investigate(db, NORTH, key, AT)[0]
    assert report["reason"] == "exposure_review" and report["counts"]["escalations"] == 0
    assert [r["rule"] for r in queue(db, NORTH, key)["cases"]] == ["exposure"]


def test_selector_scope() -> None:
    start = NOW
    end = NOW + timedelta(minutes=1)
    item = dict(
        source="cloudtrail",
        bucket="bank",
        action="GetObject",
        start=start.isoformat(),
        end=end.isoformat(),
        available_at=end.isoformat(),
        status="covered",
    )

    def check(*rows: dict[str, str]) -> str:
        return str(
            coverage_at(list(rows), "cloudtrail", "bank", "GetObject", start, end, end)["status"]
        )

    assert check(item) == "covered"
    mid = (start + timedelta(seconds=20)).isoformat()
    assert check(dict(item, end=mid), dict(item, start=mid)) == "covered"
    for invalid in (
        dict(bucket="other"),
        dict(action="PutObject"),
        dict(start=mid),
        dict(end=mid),
        dict(available_at=(end + timedelta(microseconds=1)).isoformat()),
    ):
        assert check({**item, **invalid}) == "unknown"
    assert check(item, dict(item, status="excluded")) == "conflicting"
    assert (
        check(
            item,
            dict(
                item,
                start=end.isoformat(),
                end=(end + timedelta(hours=1)).isoformat(),
                status="excluded",
            ),
        )
        == "covered"
    )


def test_unknown_coverage(db: sa.Engine) -> None:
    key = dataset(db, 10)
    assert not investigate(db, NORTH, key, "2027-01-04T10:06:00Z")[0]["selectors"]
    report = investigate(db, NORTH, key, AT)[0]
    assert report["reason"] == "unverified_coverage" and len(report["selectors"]) == 3
    assert report["coverage"][0]["status"] == "unknown"
    assert report["claims"]["object_scope_unknown"] and "zero_reads" not in report["claims"]
    assert investigate(db, NORTH, key, None, rerun=UUID(report["analysis_id"]))[0] == report


def test_route_withdrawal(db: sa.Engine) -> None:
    key = dataset(db, 6)
    investigate(db, NORTH, key, "2027-01-04T10:09:00Z")
    current = queue(db, NORTH, key)
    route = next(row for row in current["cases"] if row["rule"] == "route_read")
    assert route["disposition"] == "review_attribution" and route["sequence"] == 2
    investigate(db, NORTH, key, AT)
    assert queue(db, NORTH, key) == current


def test_late_cloud_resolves_collection_question(db: sa.Engine, tmp_path: Path) -> None:
    attempt = evidence(10)[0]
    operation = {**evidence(5)[1], "available_at": "2027-01-04T10:09:00Z"}
    key = imported(db, tmp_path, uuid4().hex[:16], [operation, attempt])
    first = investigate(db, NORTH, key, AT)[0]
    assert first["reason"] == "unverified_coverage"
    prior = queue(db, NORTH, key)["cases"][0]
    final = investigate(db, NORTH, key, operation["available_at"])[0]
    assert final["counts"]["successful_reads"] == 1
    assert "object_scope_unknown" not in final["claims"]
    current = queue(db, NORTH, key)["cases"][0]
    assert current["case_id"] == prior["case_id"]
    assert current["sequence"] == 2 and current["disposition"] == "operation_observed"
    assert current["scope"]["status"] == "unknown"
    assert len(current["evidence"]) == 2
    assert investigate(db, NORTH, key, AT)[0] == first
    assert queue(db, NORTH, key)["cases"] == [current]
