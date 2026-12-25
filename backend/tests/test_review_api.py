"""Exercise all four review endpoints against real PostgreSQL snapshots."""

from collections.abc import Iterator
from datetime import datetime
from typing import Any
from uuid import uuid4

import pytest
import sqlalchemy as sa
from fastapi.testclient import TestClient
from test_cases import NORTH, SOUTH
from test_queue import dataset
from test_workspaces import ORIGIN, login

from app.cases import investigate
from app.database import memberships
from app.main import create_app
from app.review_api import Budget
from app.review_models import Decision, QueueEntry, QueuePage, SourcePage, TimelinePage

API = "/api/v1"
LATE = "2027-01-04T10:09:00Z"
EARLY = "2027-01-04T10:08:00Z"


@pytest.fixture
def client(db: sa.Engine) -> Iterator[TestClient]:
    with TestClient(create_app(db), headers={"Origin": ORIGIN}) as browser:
        yield browser


def pages(client: TestClient, path: str, **params: Any) -> list[dict[str, Any]]:
    rows = []
    seen = set()
    while True:
        response = client.get(API + path, params=params)
        assert response.status_code == 200, response.text
        page = response.json()
        assert page["schema_version"] == "review-v1"
        rows.extend(page["items"])
        cursor = page["next_cursor"]
        if cursor is None:
            return rows
        assert cursor not in seen
        seen.add(cursor)
        params["cursor"] = cursor


def test_empty(client: TestClient) -> None:
    login(client)
    assert pages(client, "/cases") == pages(client, "/sources") == []


def test_web_and_cloud_match_saved_cli(client: TestClient, db: sa.Engine) -> None:
    login(client)
    for n, signal in [(6, "web"), (7, "cloud")]:
        key = dataset(db, n)
        before = investigate(db, NORTH, key, EARLY)[0]
        final = investigate(db, NORTH, key, LATE)[0]
        entry = next(r for r in pages(client, "/cases") if r["first_signal"] == signal)
        assert entry["service"] == "portal" and entry["changed_claims"]
        path = "/cases/" + entry["case_id"]
        for params, cli in (
            ({"as_of": EARLY}, before),
            ({}, final),
            ({"analysis_id": before["analysis_id"]}, before),
        ):
            response = client.get(API + path, params=params)
            assert response.status_code == 200, response.text
            body = response.json()
            Decision.model_validate(body)
            for k in (
                "claims",
                "analysis_id",
                "dataset_id",
                "reason",
                "rule_version",
                "counts",
                "decision",
                "next_record",
                "limits",
                "conflicts",
            ):
                assert body[k] == cli[k]
            assert "work" not in body and "content_base64" not in response.text
            assert datetime.fromisoformat(body["as_of"]) == datetime.fromisoformat(cli["as_of"])
            assert [row["raw_reference"] for row in body["evidence"]] == [
                row["raw_reference"] for row in cli["evidence"]
            ]
            for order, field in (("event", "time"), ("arrival", "available_at")):
                timeline = pages(client, path + "/timeline", limit=1, order=order, **params)
                assert timeline == sorted(
                    body["evidence"], key=lambda row: (row[field], row["ref"])
                )
        assert client.get(API + path, params={"as_of": "2027-01-04T09:00:00Z"}).status_code == 404
        assert client.get(API + path, params={"analysis_id": str(uuid4())}).status_code == 404
        if signal == "web":
            assert len(pages(client, path + "/timeline", source="gateway")) == 2
            assert (
                len(pages(client, path + "/timeline", source="gateway", order="arrival", end=EARLY))
                == 1
            )
            assert not pages(client, path + "/timeline", source="source_alert")
            assert entry["sequence"] == 2 and entry["disposition"] == "review_attribution"


def test_cursor_stability(client: TestClient, db: sa.Engine) -> None:
    login(client)
    for n in (5, 6, 7, 9):
        investigate(db, NORTH, dataset(db, n), EARLY)
    original = pages(client, "/cases")
    assert len(original) > 3
    first = client.get(API + "/cases?limit=1").json()
    page = QueuePage.model_validate(first)
    assert page.next_cursor
    investigate(db, NORTH, dataset(db, 8), EARLY)
    assert first["items"] + pages(client, "/cases", limit=2, cursor=page.next_cursor) == original
    assert pages(client, "/cases", limit=1) == pages(client, "/cases")
    assert client.get(API + "/sources", params={"cursor": page.next_cursor}).status_code == 422
    url = API + "/cases/" + original[0]["case_id"] + "/timeline"
    timeline = TimelinePage.model_validate(client.get(url + "?limit=1").json())
    assert timeline.next_cursor
    assert (
        client.get(url, params={"cursor": timeline.next_cursor, "order": "arrival"}).status_code
        == 422
    )


def test_sources_and_late_coverage(client: TestClient, db: sa.Engine) -> None:
    login(client)
    key = dataset(db, 10)
    report = investigate(db, NORTH, key, EARLY)[0]
    assert report["coverage"][0]["status"] == "unknown"
    sources = pages(client, "/sources", limit=1)
    assert sources == pages(client, "/sources")
    page = SourcePage.model_validate(client.get(API + "/sources").json())
    item = next(r for r in page.items if r.dataset_id == key)
    assert item.last_successful_checkpoint == 1 and item.rejected == 0
    cloud = next(s for s in item.sources if s.source == "cloudtrail")
    assert cloud.last_accepted_at is None and cloud.lag_seconds is None and cloud.accepted == 0
    assert len(cloud.coverage) == 3 and cloud.coverage[0].action == "GetObject"
    assert next(s for s in item.sources if s.source == "application").lag_seconds == 298
    assert "manifest" not in page.model_dump_json()


def test_authorization_and_bad_filters(client: TestClient, db: sa.Engine) -> None:
    investigate(db, NORTH, dataset(db, 6), LATE)
    login(client)
    entry = pages(client, "/cases")[0]
    url = API + "/cases/" + entry["case_id"]
    paths = [API + "/cases", API + "/sources", url, url + "/timeline"]
    for path in paths:
        assert client.get(path, headers={"X-Workspace": str(SOUTH.organization)}).status_code == 403
    for query in ("limit=0", "limit=101", "cursor=bad", "organization_id=other", "limit=1&limit=2"):
        response = client.get(paths[0] + "?" + query)
        assert response.status_code == 422 and query not in response.text
    for query in (
        "order=other",
        "source=attacker",
        "start=yesterday",
        "end=2027-01-04T10:00:00",
        "start=1970-01-01T00:00:00Z",
        "end=2030-01-01T00:00:00Z",
    ):
        assert client.get(url + "/timeline?" + query).status_code == 422
    assert client.get(url + "?as_of=2027-01-01").status_code == 422
    client.cookies.clear()
    assert all(client.get(p).status_code == 401 for p in paths)
    login(client, "south")
    assert all(client.get(p).status_code == 403 for p in paths)
    with db.begin() as conn:
        conn.execute(
            memberships.update().where(memberships.c.user_id == SOUTH.user).values(role="analyst")
        )
    try:
        assert pages(client, "/cases") == pages(client, "/sources") == []
        for p in paths[2:]:
            response = client.get(p)
            assert (
                response.status_code == 404
                and response.json() == client.get(API + f"/cases/{uuid4()}").json()
            )
        with db.begin() as conn:
            conn.execute(memberships.delete().where(memberships.c.user_id == SOUTH.user))
        assert all(client.get(p).status_code == 403 for p in paths)
    finally:
        with db.begin() as conn:
            conn.execute(memberships.delete().where(memberships.c.user_id == SOUTH.user))
            conn.execute(
                memberships.insert().values(
                    user_id=SOUTH.user, organization_id=SOUTH.organization, role="reader"
                )
            )


def test_limit_and_schema(
    client: TestClient, monkeypatch: pytest.MonkeyPatch, db: sa.Engine
) -> None:
    login(client)
    budget = Budget(1)
    original = budget.check
    monkeypatch.setattr(Budget, "check", lambda self, user: original(user))
    assert client.get(API + "/cases").status_code == 200
    blocked = client.get(API + "/sources")
    assert blocked.status_code == 429 and blocked.headers["retry-after"] == "60"
    schemas = create_app(db).openapi()["components"]["schemas"]
    expected = {
        "case_id",
        "dataset_id",
        "analysis_id",
        "service",
        "first_signal",
        "first_at",
        "as_of",
        "updated_at",
        "sequence",
        "changed_claims",
        "priority",
        "disposition",
        "reason",
        "rule",
        "rule_version",
        "catalog_version",
    }
    assert set(schemas["QueueEntry"]["required"]) == expected == set(QueueEntry.model_fields)
    assert schemas["Decision"]["properties"]["schema_version"]["const"] == "review-v1"
    assert "candidate" in schemas["Link"]["required"]
    assert "lag_seconds" in schemas["SourceHealth"]["required"]
