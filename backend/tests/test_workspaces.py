"""Use only the disposable, independently configured lab_test database."""

from collections.abc import Iterator
from typing import Any
from uuid import uuid4

import pytest
import sqlalchemy as sa
from conftest import PASSWORDS
from fastapi.testclient import TestClient

from app.cli import seed, stable_id
from app.database import datasets, memberships, organizations, sessions, users
from app.main import COOKIE, create_app, digest

ORIGIN = "http://127.0.0.1:8080"


@pytest.fixture
def client(db: sa.Engine) -> Iterator[TestClient]:
    with TestClient(create_app(db), headers={"Origin": ORIGIN}) as browser:
        yield browser


def login(client: TestClient, name: str = "north") -> dict[str, Any]:
    reply = client.post("/api/v1/session", json={"username": name, "password": PASSWORDS[name]})
    assert reply.status_code == 204
    assert "HttpOnly" in reply.headers["set-cookie"]
    assert "SameSite=strict" in reply.headers["set-cookie"]
    return dict(client.get("/api/v1/me").json()["workspaces"][0])


def url(workspace: dict[str, Any]) -> str:
    return f"/api/v1/organizations/{workspace['id']}/datasets"


def test_session_digest() -> None:
    assert digest("a") != digest("b")
    assert len(digest("a")) == 64


def test_migration_and_repeat_seed(db: sa.Engine) -> None:
    with db.connect() as conn:
        assert conn.scalar(sa.text("SELECT version_num FROM alembic_version")) == "004"
        for table in (organizations, users, memberships, datasets):
            assert conn.scalar(sa.select(sa.func.count()).select_from(table)) == 2
        for value in conn.scalars(sa.select(users.c.password_hash)):
            assert value.startswith("$argon2id$")


def test_refuse_non_demo(db: sa.Engine) -> None:
    with db.connect() as conn:
        conn.execute(organizations.update().values(is_demo=False))
        with pytest.raises(RuntimeError):
            seed(conn, PASSWORDS)


def test_cross_tenant_foreign_key(db: sa.Engine) -> None:
    with db.connect() as conn:
        foreign = uuid4()
        conn.execute(organizations.insert().values(id=foreign, name="No integrations"))
        with pytest.raises(sa.exc.IntegrityError):
            conn.execute(
                datasets.insert().values(
                    organization_id=foreign,
                    id=uuid4(),
                    integration_id=stable_id("import"),
                    case_label="Case 014",
                    summary="Example",
                )
            )


def test_unauthenticated(client: TestClient) -> None:
    assert client.get("/health/ready").status_code == 204
    for path in ("/docs", "/redoc", "/openapi.json"):
        assert client.get(path).status_code == 404
    assert client.get("/api/v1/me").status_code == 401
    assert client.get(url({"id": uuid4()})).status_code == 401
    assert client.delete("/api/v1/session").status_code == 401


def test_credential_errors_do_not_echo_inputs(client: TestClient) -> None:
    marker = "sensitive-marker"
    for name in ("north", "nonexistent"):
        response = client.post("/api/v1/session", json={"username": name, "password": marker})
        assert response.status_code == 401
        assert marker not in response.text
    invalid = client.post("/api/v1/session", json={"password": marker})
    assert invalid.status_code == 422
    assert marker not in invalid.text


def test_origin_required(client: TestClient) -> None:
    login(client)
    client.headers["origin"] = "https://untrusted.invalid"
    assert (
        client.post(
            "/api/v1/session", json={"username": "north", "password": PASSWORDS["north"]}
        ).status_code
        == 403
    )
    assert client.delete("/api/v1/session").status_code == 403
    assert client.get("/api/v1/me").status_code == 200
    del client.headers["origin"]
    assert client.delete("/api/v1/session").status_code == 403


def test_isolation_in_both_directions(client: TestClient) -> None:
    north = login(client)
    assert north["role"] == "analyst"
    first = client.get(url(north)).json()[0]
    assert first["summary"] == "Portal summary request"
    south = login(client, "south")
    assert south["role"] == "reader"
    second = client.get(url(south)).json()[0]
    assert second["case_label"] == first["case_label"]
    assert second["id"] == first["id"]
    assert second["summary"] == "Statement export review"
    assert client.get(url(north)).status_code == 404
    assert client.get(url(north)).json() == client.get(url({"id": uuid4()})).json()
    login(client)
    assert client.get(url(south)).status_code == 404


def test_revocation(client: TestClient, db: sa.Engine) -> None:
    workspace = login(client)
    with db.begin() as conn:
        conn.execute(memberships.delete().where(memberships.c.user_id == stable_id("north")))
    try:
        assert client.get("/api/v1/me").status_code == 403
        assert client.get(url(workspace)).status_code == 404
    finally:
        with db.begin() as conn:
            conn.execute(
                memberships.insert().values(
                    user_id=stable_id("north"),
                    organization_id=stable_id("NovaBank Lab"),
                    role="analyst",
                )
            )


def test_logout_and_expiry(client: TestClient, db: sa.Engine) -> None:
    login(client)
    token = client.cookies[COOKIE]
    assert client.delete("/api/v1/session").status_code == 204
    client.cookies.set(COOKIE, token)
    assert client.get("/api/v1/me").status_code == 401
    client.cookies.clear()
    login(client)
    with db.begin() as conn:
        conn.execute(sessions.update().values(expires_at=sa.func.now()))
    assert client.get("/api/v1/me").status_code == 401


def test_unavailable_database(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("DB_HOST", "127.0.0.1")
    monkeypatch.setenv("DB_PORT", "1")
    with TestClient(create_app(), headers={"Origin": ORIGIN}) as browser:
        browser.cookies.set(COOKIE, "z" * 43)
        for path in ("/health/ready", "/api/v1/me"):
            response = browser.get(path)
            assert response.status_code == 503
            assert "postgres" not in response.text
        assert (
            browser.post(
                "/api/v1/session", json={"username": "north", "password": PASSWORDS["north"]}
            ).status_code
            == 503
        )
