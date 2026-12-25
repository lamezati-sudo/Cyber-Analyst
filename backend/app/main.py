"""Same-origin lab API. Access always requires a current database session."""

import hashlib
import os
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated
from uuid import UUID

import sqlalchemy as sa
from argon2 import PasswordHasher
from argon2.exceptions import VerificationError
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request, Response
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from pydantic import BaseModel, Field, SecretStr, ValidationError

from app.database import create_engine, datasets, memberships, organizations, sessions, users
from app.review_api import register

COOKIE = "lab_session"
LIFETIME = timedelta(hours=2)
hasher = PasswordHasher()
placeholder = hasher.hash(secrets.token_urlsafe(32))


class Credentials(BaseModel):
    username: str = Field(min_length=1, max_length=48)
    password: SecretStr = Field(min_length=1, max_length=128)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def same_origin(request: Request) -> None:
    if request.headers.get("origin") != os.environ["LAB_ORIGIN"]:
        raise HTTPException(403, "Invalid origin")


def account(request: Request) -> UUID:
    token = request.cookies.get(COOKIE, "")
    if len(token) != 43:
        raise HTTPException(401, "Sign in required")
    db: sa.Engine = request.app.state.db
    with db.connect() as conn:
        identity = conn.scalar(
            sa.select(users.c.id)
            .select_from(users.join(sessions))
            .where(
                users.c.active,
                sessions.c.token_digest == digest(token),
                sessions.c.expires_at > sa.func.now(),
            )
        )
    if not isinstance(identity, UUID):
        raise HTTPException(401, "Sign in required")
    return identity


def create_app(engine: sa.Engine | None = None) -> FastAPI:
    app = FastAPI(openapi_url=None, docs_url=None, redoc_url=None, redirect_slashes=False)
    db = engine if engine is not None else create_engine()
    app.state.db = db

    @app.exception_handler(ValidationError)
    def invalid_snapshot(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse({"detail": "Saved data unavailable"}, status_code=503)

    @app.exception_handler(sa.exc.SQLAlchemyError)
    def unavailable(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse({"detail": "Unavailable"}, status_code=503)

    @app.exception_handler(RequestValidationError)
    def invalid(request: Request, exc: Exception) -> JSONResponse:
        return JSONResponse({"detail": "Invalid request"}, status_code=422)

    @app.get("/health/ready")
    def ready() -> Response:
        try:
            with db.connect() as conn:
                if conn.scalar(sa.text("SELECT version_num FROM alembic_version")) == "010":
                    conn.execute(
                        sa.select(users.c.id, memberships.c.role)
                        .select_from(users.join(memberships))
                        .limit(0)
                    )
                    return Response(status_code=204)
        except sa.exc.SQLAlchemyError:
            pass
        return Response(status_code=503)

    @app.post("/api/v1/session", dependencies=[Depends(same_origin)])
    def login(credentials: Credentials, request: Request) -> Response:
        with db.begin() as conn:
            row = conn.execute(
                sa.select(users.c.id, users.c.password_hash).where(
                    users.c.username == credentials.username, users.c.active
                )
            ).first()
            try:
                hasher.verify(
                    row.password_hash if row else placeholder,
                    credentials.password.get_secret_value(),
                )
            except VerificationError:
                raise HTTPException(401, "Invalid credentials") from None
            if row is None:
                raise HTTPException(401, "Invalid credentials")
            token = secrets.token_urlsafe(32)
            conn.execute(
                sessions.delete().where(
                    sa.or_(
                        sessions.c.expires_at <= sa.func.now(),
                        sessions.c.token_digest == digest(request.cookies.get(COOKIE, "")),
                    )
                )
            )
            issued = conn.scalar(
                sessions.insert()
                .values(
                    token_digest=digest(token),
                    user_id=row.id,
                    expires_at=datetime.now(UTC) + LIFETIME,
                )
                .returning(sessions.c.user_id)
            )
            if issued is None:
                raise HTTPException(401, "Invalid credentials")
        response = Response(status_code=204)
        response.set_cookie(
            COOKIE,
            token,
            httponly=True,
            samesite="strict",
            max_age=int(LIFETIME.total_seconds()),
            secure=os.environ["LAB_ORIGIN"].startswith("https://"),
        )
        return response

    # Apply authentication by default to all workspace routes.
    protected = APIRouter(prefix="/api/v1", dependencies=[Depends(account)])

    @protected.delete("/session", dependencies=[Depends(same_origin)])
    def logout(request: Request) -> Response:
        with db.begin() as conn:
            conn.execute(
                sessions.delete().where(sessions.c.token_digest == digest(request.cookies[COOKIE]))
            )
        response = Response(status_code=204)
        response.delete_cookie(COOKIE)
        return response

    @protected.get("/me")
    def me(user_id: Annotated[UUID, Depends(account)]) -> dict[str, object]:
        with db.connect() as conn:
            rows = conn.execute(
                sa.select(
                    users.c.display_name,
                    organizations.c.id,
                    organizations.c.name,
                    memberships.c.role,
                )
                .select_from(users.join(memberships).join(organizations))
                .where(users.c.id == user_id, users.c.active)
                .order_by(organizations.c.name)
            ).all()
            if not rows:
                raise HTTPException(403, "Membership required")
            return {
                "display_name": rows[0].display_name,
                "workspaces": [dict(id=r.id, name=r.name, role=r.role) for r in rows],
            }

    @protected.get("/organizations/{organization_id}/datasets")
    def catalog(
        organization_id: UUID, user_id: Annotated[UUID, Depends(account)]
    ) -> list[dict[str, object]]:
        with db.connect() as conn:
            rows = (
                conn.execute(
                    sa.select(datasets.c.id, datasets.c.case_label, datasets.c.summary)
                    .select_from(
                        memberships.join(users).outerjoin(
                            datasets, memberships.c.organization_id == datasets.c.organization_id
                        )
                    )
                    .where(
                        memberships.c.user_id == user_id,
                        users.c.active,
                        memberships.c.organization_id == organization_id,
                    )
                    .order_by(datasets.c.case_label)
                )
                .mappings()
                .all()
            )
            if not rows:
                raise HTTPException(404, "Workspace unavailable")
            return [dict(row) for row in rows if row["id"] is not None]

    register(protected, account, same_origin)
    app.include_router(protected)
    return app
