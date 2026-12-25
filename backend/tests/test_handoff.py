"""Verify cited notes, immutable report pairs, authorization and disclosure boundaries."""

import json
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

from app.bundle import digest, load
from app.cases import investigate
from app.database import memberships
from app.handoff import markdown
from app.importer import ingest, inspect
from app.main import create_app
from app.queue import queue
from app.storage_v1 import normalized
from app.storage_v6 import access, reports


@pytest.fixture
def client(db: sa.Engine) -> Iterator[TestClient]:
    with TestClient(create_app(db), headers={"Origin": ORIGIN}) as c:
        login(c)
        yield c


def path(case: str) -> str:
    return f"{API}/cases/{case}"


def note(saved: dict[str, Any]) -> dict[str, Any]:
    return dict(
        analysis_id=saved["analysis_id"],
        body='SECRET_NOTE <img onerror="test">',
        assessment="follow_up",
        citations=[saved["evidence"][0]["raw_reference"]],
    )


def test_freeze_edit_and_late_correction(client: TestClient, db: sa.Engine) -> None:
    data = dataset(db, 6)
    early = investigate(db, NORTH, data, EARLY)[0]
    case = next(c["case_id"] for c in queue(db, NORTH, data)["cases"] if c["rule"] == "route_read")
    base = path(case)
    ident = early["analysis_id"]
    payload = note(early)
    ref = payload["citations"][0]
    assert (
        client.get(
            API + "/evidence/" + ref, params=dict(case_id=case, analysis_id=ident)
        ).status_code
        == 200
    )
    inspect(db, NORTH, data, UUID(ref), True)
    first = client.post(base + "/notes", json=payload)
    assert first.status_code == 201, first.text
    original = first.json()["id"]

    def records(pin: str) -> dict[str, Any]:
        result = client.get(base + "/notes", params={"analysis_id": pin})
        assert result.status_code == 200, result.text
        return dict(result.json())

    saved = records(ident)["notes"][0]
    assert saved["body"] == payload["body"] and saved["author"] and saved["created_at"]
    assert saved["citations"] == [ref] and saved["editable"]

    def download(fmt: str, analysis: str = ident, report: str | None = None) -> bytes:
        result = client.post(
            base + "/exports", json=dict(analysis_id=analysis, format=fmt, report_id=report)
        )
        assert result.status_code == 200, result.text
        assert result.headers["content-disposition"].startswith("attachment;")
        assert result.headers["cache-control"] == "no-store"
        for marker in (
            b"SECRET_NOTE",
            b"img onerror",
            b"demo-07.pdf",
            b"client_ip",
            b"session_arn",
            b"interaction_id=",
            b"source_fields",
        ):
            assert marker not in result.content
        return bytes(result.content)

    frozen = download("json")
    doc = json.loads(frozen)
    key = doc["report_id"]
    md = download("markdown", report=key)
    assert markdown(doc) == md
    assert doc["analyst_assessments"][0]["citations"] == [ref]
    assert doc["affected_keys"] and doc["counts"]["linked_reads"] == 1
    assert doc["claims"]["web_read_linked"]
    edited = {
        **payload,
        "body": "Updated SECRET_NOTE",
        "assessment": "escalate",
        "previous": original,
    }
    assert client.post(base + "/notes", json=edited).status_code == 201
    assert client.post(base + "/notes", json=edited).status_code == 409
    before = records(ident)
    assert before["notes"][0]["superseded"] and not before["notes"][0]["editable"]
    assert before["notes"][1]["previous"] == original and before["archives"][0]["superseded"]
    revised = json.loads(download("json"))
    assert (
        revised["report_id"] != key
        and revised["analyst_assessments"][0]["assessment"] == "escalate"
    )
    assert revised["claims"] == doc["claims"] == json.loads(frozen)["claims"]
    late = investigate(db, NORTH, data, LATE)[0]
    after = late["analysis_id"]
    new = json.loads(download("json", after))
    assert new["reason"] == "conflicting_mapping" and new["counts"]["linked_reads"] == 0
    assert new["counts"]["successful_reads"] == 1 and new["rejected_alternatives"]
    assert not new["analyst_assessments"] and new["conflicts"]
    assert new["gaps"]["unresolved_attribution"] == new["conflicts"]
    assert new["gaps"]["collection_unknown"] == new["coverage"][0]["evidence"]
    assert any(
        row["source"] == "cloudtrail" and row["action"] == "GetObject" for row in new["evidence"]
    )
    assert download("json", report=key) == frozen and download("markdown", report=key) == md
    assert len(records(ident)["archives"]) == 2
    latest = records(after)
    assert not latest["notes"] and sum(a["superseded"] for a in latest["archives"]) == 2
    future = next(r["raw_reference"] for r in late["evidence"] if r not in early["evidence"])
    assert client.post(base + "/notes", json={**payload, "citations": [future]}).status_code == 422
    assert (
        client.post(
            base + "/exports", json=dict(analysis_id=after, format="json", report_id=key)
        ).status_code
        == 404
    )
    with db.connect() as conn:
        events = conn.execute(sa.select(access).where(access.c.dataset_id == data)).all()
        assert (
            conn.scalar(
                sa.select(sa.func.count()).select_from(reports).where(reports.c.dataset_id == data)
            )
            == 3
        )
    assert all(r.actor == NORTH.user and r.created_at for r in events)
    assert {
        "note_create",
        "note_edit",
        "notes_view",
        "evidence_view",
        "inspect_raw",
        "export_json",
        "export_markdown",
    } <= {r.action for r in events}
    assert sum(r.action == "note_edit" for r in events) == 1
    assert any(r.digest == digest(md) and str(r.target) == key for r in events)
    assert "SECRET_NOTE" not in str(events)


def test_unauthorized_and_invalid(client: TestClient, db: sa.Engine) -> None:
    data = dataset(db, 5)
    saved = investigate(db, NORTH, data, LATE)[0]
    base = path(queue(db, NORTH, data)["cases"][0]["case_id"])
    pin = saved["analysis_id"]
    body = note(saved)
    bad: dict[str, Any]
    for bad in (
        dict(body=" "),
        dict(body="line\nnext"),
        dict(body="a" * 2001),
        dict(assessment="unknown"),
        dict(author="spoof"),
        dict(citations=[]),
        dict(citations=body["citations"] * 2),
        dict(citations=[str(uuid4())]),
    ):
        reply = client.post(base + "/notes", json={**body, **bad})
        assert reply.status_code == 422 and "SECRET_NOTE" not in reply.text
    actions = [(base + "/notes", body), (base + "/exports", dict(analysis_id=pin, format="json"))]
    for url, payload in actions:
        for headers in (
            {"Origin": "https://foreign.invalid"},
            {"Origin": ""},
            {"X-Workspace": str(uuid4())},
        ):
            assert client.post(url, json=payload, headers=headers).status_code == 403
        assert client.post(url, json={**payload, "analysis_id": str(uuid4())}).status_code == 404

    def denied(status: int) -> None:
        for url, payload in actions:
            assert client.post(url, json=payload).status_code == status
        assert client.get(base + "/notes", params=dict(analysis_id=pin)).status_code == status

    client.cookies.clear()
    denied(401)
    login(client, "south")
    denied(403)
    with db.begin() as conn:
        conn.execute(
            memberships.update().where(memberships.c.user_id == SOUTH.user).values(role="analyst")
        )
    try:
        denied(404)
        with db.begin() as conn:
            conn.execute(memberships.delete().where(memberships.c.user_id == SOUTH.user))
        denied(403)
    finally:
        with db.begin() as conn:
            conn.execute(memberships.delete().where(memberships.c.user_id == SOUTH.user))
            conn.execute(
                memberships.insert().values(
                    user_id=SOUTH.user, organization_id=SOUTH.organization, role="reader"
                )
            )


@pytest.mark.parametrize("number", range(1, 11))
def test_each_scenario(client: TestClient, db: sa.Engine, number: int) -> None:
    if number <= 4:
        key = [FIRST, "569fc6a88dab3247", "cc7da5962140f2ae", "3d28ef10c64185bb"][number - 1]
        data = UUID(ingest(db, NORTH, load(FIXTURES, key))["dataset_id"])
    else:
        data = dataset(db, number)
    saved = investigate(db, NORTH, data, LATE)[0]
    case = queue(db, NORTH, data)["cases"][0]["case_id"]
    response = client.post(
        path(case) + "/exports", json=dict(analysis_id=saved["analysis_id"], format="json")
    )
    assert response.status_code == 200, response.text
    doc = response.json()
    refs = {r["ref"]: r["raw_reference"] for r in saved["evidence"]}
    assert {r["id"] for r in doc["evidence"]} == set(refs.values())
    for name in ("decision", "reason", "counts", "next_record", "limits", "status"):
        assert doc[name] == saved[name]
    assert doc["claims"] == {k: [refs[r] for r in v] for k, v in saved["claims"].items()}
    for item in doc["supported_links"] + doc["rejected_alternatives"] + doc["coverage"]:
        assert set(item["evidence"]) <= set(refs.values())
    assert len(doc["affected_keys"]) == saved["counts"]["distinct_successful_objects"]
    assert len(doc["denials"]) == saved["counts"]["denied_attempts"]
    assert all(len(r["sha256"]) == 64 and r["line"] for r in doc["evidence"])


def test_only_author_may_edit_shared_note(client: TestClient, db: sa.Engine) -> None:
    data = dataset(db, 5)
    saved = investigate(db, NORTH, data, LATE)[0]
    url = path(queue(db, NORTH, data)["cases"][0]["case_id"]) + "/notes"
    body = note(saved)
    key = client.post(url, json=body).json()["id"]
    with db.begin() as conn:
        conn.execute(
            memberships.update()
            .where(memberships.c.user_id == SOUTH.user)
            .values(role="analyst", organization_id=NORTH.organization)
        )
    try:
        client.cookies.clear()
        login(client, "south")
        rows = client.get(url, params=dict(analysis_id=saved["analysis_id"])).json()["notes"]
        assert any(r["id"] == key and not r["editable"] for r in rows)
        assert client.post(url, json={**body, "previous": key}).status_code == 404
    finally:
        with db.begin() as conn:
            conn.execute(
                memberships.update()
                .where(memberships.c.user_id == SOUTH.user)
                .values(role="reader", organization_id=SOUTH.organization)
            )


def test_source_marker_excluded_before_archiving(client: TestClient, db: sa.Engine) -> None:
    data = dataset(db, 7)
    # A new cutoff guarantees this exercises first serialization, not archive replay.
    saved = investigate(db, NORTH, data, "2027-01-04T10:09:01Z")[0]
    case = queue(db, NORTH, data)["cases"][0]["case_id"]
    marker = "REDACTION_CANARY_496"
    # Simulate an adapter retaining extra private data. Only the disposable
    # test database owner can change the projection.
    with db.begin() as conn:
        conn.execute(
            normalized.update()
            .where(normalized.c.dataset_id == data)
            .values(
                source_fields=normalized.c.source_fields.op("||")(
                    sa.cast(
                        sa.literal(
                            json.dumps(
                                {
                                    "resource": marker,
                                    "cookie": marker,
                                    "client_ip": marker,
                                    "query": marker,
                                    "principal": marker,
                                    "role": marker,
                                    "session_arn": marker,
                                    "key": marker,
                                    "body": marker,
                                }
                            )
                        ),
                        sa.dialects.postgresql.JSONB,
                    )
                )
            )
        )
    for fmt in ("json", "markdown"):
        response = client.post(
            path(case) + "/exports", json=dict(analysis_id=saved["analysis_id"], format=fmt)
        )
        assert response.status_code == 200 and marker not in response.text
    with db.connect() as conn:
        row = conn.execute(
            sa.select(reports).where(
                reports.c.dataset_id == data, reports.c.analysis_id == UUID(saved["analysis_id"])
            )
        ).one()
        assert marker.encode() not in row.json_bytes + row.markdown_bytes


def test_markdown_literals() -> None:
    payload = "`\n# title\n<img src=x>\r\n[open](javascript:test)\n```"
    rendered = markdown(
        {"decision": payload, "claims": {payload: [payload]}, "evidence": [{"id": payload}]}
    )
    assert b"<img" not in rendered and b"\n# title" not in rendered and b"```" not in rendered
