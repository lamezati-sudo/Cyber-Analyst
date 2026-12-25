FROM python:3.14-slim AS base
WORKDIR /srv
ENV UV_PYTHON_DOWNLOADS=never UV_NO_CACHE=1 PATH="/srv/.venv/bin:$PATH" PYTHONDONTWRITEBYTECODE=1
RUN pip install --no-cache-dir uv==0.14.0
COPY pyproject.toml uv.lock ./
RUN uv sync --locked --no-dev
COPY alembic.ini ./
COPY migrations migrations
COPY app app

FROM base AS test
RUN uv sync --locked
COPY tests tests
USER 10001
CMD ["pytest", "-q", "-p", "no:cacheprovider"]

FROM base AS runtime
USER 10001
CMD ["uvicorn","app.main:create_app","--factory","--host","0.0.0.0","--port","8000","--no-access-log","--no-proxy-headers"]
