"""Synthetic isolation and recovery exercises against the disposable lab_test database."""

from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from pathlib import Path
from threading import Barrier
from typing import Any
from uuid import UUID

import pytest
import sqlalchemy as sa
from conftest import PASSWORDS
from fastapi.testclient import TestClient
from test_bundle import FIXTURES, KEY, stage
from test_cases import NORTH, SOUTH
from test_queue import dataset
from test_review_api import API, LATE
from test_workspaces import ORIGIN, login

from app import importer
from app.bundle import Problem, load
from app.cases import investigate
from app.database import memberships, sessions, users
from app.importer import authenticate, ingest
from app.main import create_app
from app.queue import queue
from app.storage_v6 import access, notes


def test_colliding_evidence_and_workspace_markers(
    db: sa.Engine, tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    # Reuse dataset, run, source event and raw UUIDs in both tenants.
    source = (FIXTURES / KEY / "events.jsonl").read_bytes()
    assert b'"denied"' in source
    with db.begin() as conn:
        conn.execute(
            memberships.update().where(memberships.c.user_id == SOUTH.user).values(role="analyst")
        )
    try:
        cases = []
        for actor, content in [(NORTH, source), (SOUTH, source.replace(b'"denied"', b'"success"'))]:
            stage(tmp_path, content)
            ids = iter(UUID(int=i) for i in range(1, 8))
            with monkeypatch.context() as patch:
                patch.setattr(importer, "uuid4", ids.__next__)
                receipt = ingest(db, actor, load(tmp_path, KEY))
            data = UUID(receipt["dataset_id"])
            report = investigate(db, actor, data, LATE)[0]
            case = next(
                c["case_id"] for c in queue(db, actor, data)["cases"] if c["rule"] == "exposure"
            )
            ref = next(
                r["raw_reference"] for r in report["evidence"] if r["source"] == "cloudtrail"
            )
            cases.append((case, report["analysis_id"], ref, data))
        assert cases[0][2:] == cases[1][2:] and cases[0][0] != cases[1][0]
        with TestClient(create_app(db), headers={"Origin": ORIGIN}) as client:
            for i, name in enumerate(["north", "south", "north"]):
                owner = login(client, name)
                case, pin, ref, _ = cases[i % 2]
                other, foreign, _, _ = cases[1 - i % 2]
                payload = dict(case_id=case, analysis_id=pin)
                marker = f"marker-{name}-case-body"
                path = API + "/cases/" + case
                assert client.get(API + "/cases/" + other).status_code == 404
                entries = client.get(API + "/cases").json()["items"]
                assert case in {r["case_id"] for r in entries} and not any(
                    r["case_id"] == other for r in entries
                )
                url = API + "/evidence/" + ref
                outcome = "denied" if name == "north" else "success"
                assert client.get(url, params=payload).json()["outcome"] == outcome
                assert (
                    client.get(url, params=dict(case_id=other, analysis_id=foreign)).status_code
                    == 404
                )
                if i < 2:
                    assert (
                        client.post(
                            path + "/notes",
                            json=dict(
                                analysis_id=pin,
                                body=marker,
                                assessment="follow_up",
                                citations=[ref],
                            ),
                        ).status_code
                        == 201
                    )
                result = client.get(path + "/notes", params=dict(analysis_id=pin)).json()
                assert [n["body"] for n in result["notes"]] == [marker]
                export = client.post(path + "/exports", json=dict(analysis_id=pin, format="json"))
                assert (
                    marker not in export.text and export.json()["scope"]["workspace"] == owner["id"]
                )
                assert export.json()["counts"]["denied_attempts"] == int(name == "north")
                if i == 0:
                    north_id = export.json()["report_id"]
                if i == 1:
                    assert (
                        client.post(
                            path + "/exports",
                            json=dict(analysis_id=pin, format="json", report_id=north_id),
                        ).status_code
                        == 404
                    )
    finally:
        with db.begin() as conn:
            conn.execute(
                memberships.update()
                .where(memberships.c.user_id == SOUTH.user)
                .values(role="reader")
            )


def test_disable_reactivate_requires_new_session(db: sa.Engine) -> None:
    with TestClient(create_app(db), headers={"Origin": ORIGIN}) as client:
        login(client)
        target = users.c.id == NORTH.user
        with db.begin() as conn:
            conn.execute(users.update().where(target).values(active=False))
        try:
            assert client.get(API + "/me").status_code == 401
            assert client.get(API + "/cases").status_code == 401
            with pytest.raises(Problem):
                authenticate(db, "north", PASSWORDS["north"])
            with pytest.raises(Problem):
                ingest(db, NORTH, load(FIXTURES, KEY))
            with db.begin() as conn:
                # A credential check that began before disable cannot recreate a session.
                assert (
                    conn.scalar(
                        sessions.insert()
                        .values(
                            user_id=NORTH.user,
                            token_digest="a" * 64,
                            expires_at=datetime.now(UTC) + timedelta(hours=1),
                        )
                        .returning(sessions.c.user_id)
                    )
                    is None
                )
                assert not conn.scalar(
                    sa.select(sessions.c.user_id).where(sessions.c.user_id == NORTH.user)
                )
        finally:
            with db.begin() as conn:
                conn.execute(users.update().where(target).values(active=True))
        assert client.get(API + "/me").status_code == 401
        login(client)
        assert client.get(API + "/cases").status_code == 200


@pytest.mark.parametrize("missing", ["manifest.json", "events.jsonl"])
def test_partial_delivery(tmp_path: Path, missing: str) -> None:
    file = stage(tmp_path) / missing
    file.write_bytes(file.read_bytes()[:-21])
    with pytest.raises(Problem):
        load(tmp_path, KEY)


def test_conflicting_edits_and_rollback(db: sa.Engine) -> None:
    data = dataset(db, 6)
    report = investigate(db, NORTH, data, LATE)[0]
    case = queue(db, NORTH, data)["cases"][0]["case_id"]
    path = f"{API}/cases/{case}/notes"
    value = dict(
        analysis_id=report["analysis_id"],
        citations=[report["evidence"][0]["raw_reference"]],
        assessment="follow_up",
        body="original",
    )
    app = create_app(db)
    with (
        TestClient(app, headers={"Origin": ORIGIN}) as one,
        TestClient(app, headers={"Origin": ORIGIN}) as two,
    ):
        login(one)
        login(two)

        def fail(conn: Any, cursor: Any, sql: str, *args: Any) -> None:
            if sql.startswith("INSERT INTO review_audit"):
                raise sa.exc.SQLAlchemyError("rollback-marker")

        sa.event.listen(db, "before_cursor_execute", fail)
        try:
            result = one.post(path, json=value)
            assert result.status_code == 503 and "rollback-marker" not in result.text
        finally:
            sa.event.remove(db, "before_cursor_execute", fail)
        with db.connect() as conn:
            assert not conn.scalar(sa.select(notes.c.id).where(notes.c.dataset_id == data))
        saved = one.post(path, json=value).json()["id"]
        barrier = Barrier(2, timeout=10)

        def overlap(conn: Any, cursor: Any, sql: str, *args: Any) -> None:
            if sql.startswith("INSERT INTO case_notes"):
                barrier.wait()

        sa.event.listen(db, "before_cursor_execute", overlap)
        try:
            with ThreadPoolExecutor(max_workers=2) as pool:
                jobs = [
                    pool.submit(client.post, path, json={**value, "previous": saved, "body": text})
                    for client, text in [(one, "first"), (two, "second")]
                ]
                assert sorted(job.result().status_code for job in jobs) == [201, 409]
        finally:
            sa.event.remove(db, "before_cursor_execute", overlap)
        with db.connect() as conn:
            assert (
                len(
                    conn.execute(sa.select(notes.c.id).where(notes.c.previous == UUID(saved))).all()
                )
                == 1
            )
            assert (
                len(
                    conn.execute(
                        sa.select(access.c.id).where(
                            access.c.dataset_id == data, access.c.action == "note_edit"
                        )
                    ).all()
                )
                == 1
            )
