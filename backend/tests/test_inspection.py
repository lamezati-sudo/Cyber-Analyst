"""End-to-end publication, evidence and history boundaries for the case inspector."""

from collections.abc import Iterator
from typing import Any
from uuid import UUID, uuid4

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from test_bundle import FIXTURES
from test_cases import FIRST, NORTH, SOUTH
from test_queue import dataset
from test_review_api import API, EARLY, LATE
from test_workspaces import ORIGIN, login

from app.bundle import load
from app.cases import investigate
from app.database import memberships
from app.importer import ingest
from app.main import create_app
from app.queue import queue
from app.revisions import review


@pytest.fixture
def browser(db: sa.Engine) -> Iterator[TestClient]:
    with TestClient(create_app(db), headers={"Origin": ORIGIN}) as client:
        login(client)
        yield client


def get(client: TestClient, path: str, **query: str) -> dict[str, Any]:
    response = client.get(API + path, params=query)
    assert response.status_code == 200, response.text
    return dict(response.json())


@pytest.mark.parametrize("key,matched", [(FIRST, True), ("569fc6a88dab3247", False)])
def test_every_reference(browser: TestClient, db: sa.Engine, key: str, matched: bool) -> None:
    bundle = load(FIXTURES, key)
    data = UUID(ingest(db, NORTH, bundle)["dataset_id"])
    report = investigate(db, NORTH, data, EARLY)[0]
    entry = next(r for r in queue(db, NORTH, data)["cases"] if r["rule"] != "exposure")
    params = dict(case_id=entry["case_id"], analysis_id=entry["analysis_id"])
    details = {}
    for row in report["evidence"]:
        url = "/evidence/" + row["raw_reference"]
        result = get(browser, url, **params)
        assert result["case_id"] == entry["case_id"] and result["parser_version"] == row["parser"]
        assert result["source_event_id"] == row["source_id"]
        assert result["line"] >= 1 and len(result["manifest_digest"]) == len(result["digest"]) == 64
        assert {"account", "role", "key", "client_ip", "principal", "session_arn"}.isdisjoint(
            result["fields"]
        )
        assert "content" not in result and "demo-07.pdf" not in str(result)
        assert browser.get(API + url).status_code == 422
        details[row["ref"]] = result
    for refs in report["claims"].values():
        assert set(refs) <= details.keys()
    for link in report["links"]:
        assert set(link["evidence"]) <= details.keys()
    app = next(r for r in details.values() if r["source"] == "application")
    cloud = next(r for r in details.values() if r["source"] == "cloudtrail")
    assert (app["fields"]["sdk_request_id"] == cloud["fields"]["request_id"]) == matched
    link = next(r for r in app["matches"] if r["kind"] == "sdk_s3")
    assert ("service_request_id" in link["matched"]) == matched
    assert ("service_request_id_mismatch" in link["reasons"]) != matched


@pytest.mark.parametrize("number", range(3, 11))
def test_other_bundles_resolve_all_references(
    browser: TestClient, db: sa.Engine, number: int
) -> None:
    if number <= 4:
        key = {3: "cc7da5962140f2ae", 4: "3d28ef10c64185bb"}[number]
        data = UUID(ingest(db, NORTH, load(FIXTURES, key))["dataset_id"])
    else:
        data = dataset(db, number)
    report = investigate(db, NORTH, data, LATE)[0]
    case = queue(db, NORTH, data)["cases"][0]["case_id"]
    pin = report["analysis_id"]
    snapshot = get(browser, f"/cases/{case}", analysis_id=pin)
    refs = set()
    for row in snapshot["evidence"]:
        record = get(browser, "/evidence/" + row["raw_reference"], case_id=case, analysis_id=pin)
        assert record["source_event_id"] == row["source_id"]
        refs.add(row["ref"])
    assert refs
    for claims in snapshot["claims"].values():
        assert set(claims) <= refs
    for link in snapshot["links"]:
        assert set(link["evidence"]) <= refs
    history = get(browser, f"/cases/{case}/history", analysis_id=pin)
    for claim, saved in history["claims"].items():
        if saved["sequence"] > 1:
            rows = get(browser, f"/claims/{claim}/revisions", case_id=case, analysis_id=pin)[
                "changes"
            ]
            assert rows[-1]["state"] == saved["state"]
            for change in rows:
                assert set(change["state"]["evidence"] + change["state"]["conflicts"]) <= refs


def test_cutoffs_and_revision_comparison(browser: TestClient, db: sa.Engine) -> None:
    data = dataset(db, 6)
    late = investigate(db, NORTH, data, LATE)[0]
    early = investigate(db, NORTH, data, EARLY)[0]
    case = next(r["case_id"] for r in queue(db, NORTH, data)["cases"] if r["rule"] == "route_read")
    path = f"/cases/{case}/history"
    review(db, NORTH, data, UUID(early["analysis_id"]), "note", note="Private note text")
    before = get(browser, path, analysis_id=early["analysis_id"])
    assert before["own_notes"] == 1 and "Private note text" not in str(before)
    page = get(browser, path, analysis_id=late["analysis_id"], limit="1")
    assert page["items"][0]["analysis_id"] == late["analysis_id"] and page["own_notes"] == 0
    assert (
        get(browser, path, analysis_id=late["analysis_id"], cursor=page["next_cursor"])["items"]
        == before["items"][1:]
    )
    claim = next(k for k, c in page["claims"].items() if c["state"]["kind"] == "web_read_linked")
    url = f"/claims/{claim}/revisions"

    def changes(point: dict[str, Any]) -> list[Any]:
        return list(get(browser, url, analysis_id=point["analysis_id"], case_id=case)["changes"])

    assert len(changes(early)) == 1
    rows = changes(late)
    assert [r["state"]["status"] for r in rows] == ["supported", "withdrawn"]
    assert rows[-1]["removed"] == ["web_read_linked"] and rows[-1]["added"] == ["conflict_visible"]
    assert "cloud_read" in rows[-1]["unchanged"]
    assert len(rows[-1]["state"]["conflicts"]) == 2
    extra = next(r for r in late["evidence"] if r not in early["evidence"])
    evidence_url = "/evidence/" + extra["raw_reference"]
    denied = browser.get(
        API + evidence_url, params=dict(case_id=case, analysis_id=early["analysis_id"])
    )
    assert denied.status_code == 404
    for ref in rows[-1]["state"]["conflicts"]:
        record = next(r for r in late["evidence"] if r["ref"] == ref)
        result = get(
            browser,
            "/evidence/" + record["raw_reference"],
            case_id=case,
            analysis_id=late["analysis_id"],
        )
        assert result["fields"]["interaction_id"]
    paths = [
        (url, dict(case_id=case, analysis_id=late["analysis_id"])),
        (evidence_url, dict(case_id=case, analysis_id=late["analysis_id"])),
        (path, dict(analysis_id=late["analysis_id"])),
    ]
    for name, params in paths:
        assert (
            browser.get(API + name, params={**params, "analysis_id": str(uuid4())}).status_code
            == 404
        )
    browser.cookies.clear()
    for name, params in paths:
        assert browser.get(API + name, params=params).status_code == 401
    login(browser, "south")
    for name, params in paths:
        assert browser.get(API + name, params=params).status_code == 403
    with db.begin() as conn:
        conn.execute(
            memberships.update().where(memberships.c.user_id == SOUTH.user).values(role="analyst")
        )
    try:
        for name, params in paths:
            assert browser.get(API + name, params=params).status_code == 404
        with db.begin() as conn:
            conn.execute(memberships.delete().where(memberships.c.user_id == SOUTH.user))
        for name, params in paths:
            assert browser.get(API + name, params=params).status_code == 403
    finally:
        with db.begin() as conn:
            conn.execute(memberships.delete().where(memberships.c.user_id == SOUTH.user))
            conn.execute(
                memberships.insert().values(
                    organization_id=SOUTH.organization, user_id=SOUTH.user, role="reader"
                )
            )
