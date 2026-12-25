"""Opt-in, bounded timings in the disposable Linux PostgreSQL test project."""

import json
import platform
import statistics
from collections.abc import Callable
from functools import partial
from pathlib import Path
from time import perf_counter_ns
from typing import Any
from uuid import UUID

import sqlalchemy as sa
from fastapi.testclient import TestClient
from test_bundle import FIXTURES, KEY, stage
from test_cases import NORTH
from test_review_api import API, LATE
from test_workspaces import ORIGIN, login

from app.bundle import load
from app.cases import investigate
from app.importer import ingest
from app.main import create_app
from app.queue import queue


def test_profile_lab(db: sa.Engine, tmp_path: Path) -> None:
    # One deployment, inventory, edge, gateway and SDK attempt, 95 cloud records.
    raw = (FIXTURES / KEY / "events.jsonl").read_bytes()
    cloud = next(json.loads(line) for line in raw.splitlines() if b'"source":"cloudtrail"' in line)
    for i in range(94):
        extra = {
            **cloud,
            "id": f"{i:016x}",
            "data": {**cloud["data"], "request_id": f"{i + 100:016x}", "key": f"lab-{i}.pdf"},
        }
        raw += json.dumps(extra, separators=(",", ":")).encode() + b"\n"
    stage(tmp_path, raw)
    with db.connect() as conn:
        version = conn.scalar(sa.text("SHOW server_version"))
    print(f"Python {platform.python_version()}, PostgreSQL {version}, {len(raw)} input bytes")
    counts: list[float] = []
    start = 0

    def before(*args: Any) -> None:
        nonlocal start
        start = perf_counter_ns()

    def after(*args: Any) -> None:
        counts.append((perf_counter_ns() - start) / 1e6)

    sa.event.listen(db, "before_cursor_execute", before)
    sa.event.listen(db, "after_cursor_execute", after)

    def measure[T](name: str, fn: Callable[[], T]) -> T:
        counts.clear()
        begin = perf_counter_ns()
        value = fn()
        elapsed = (perf_counter_ns() - begin) / 1e6
        samples.setdefault(name, []).append((elapsed, len(counts), sum(counts)))
        return value

    samples: dict[str, list[tuple[float, int, float]]] = {}
    try:
        with TestClient(create_app(db), headers={"Origin": ORIGIN}) as client:
            login(client)
            for n in range(6):
                result = measure("import", lambda: ingest(db, NORTH, load(tmp_path, KEY)))
                assert result["checkpoint"] == 100 and not result["issues"]
                assert result["duplicate"] == (100 if n else 0)
                data = UUID(result["dataset_id"])
                report = measure("investigate", partial(investigate, db, NORTH, data, LATE))[0]
                assert (
                    report["counts"]["denied_attempts"] == 95
                    and report["counts"]["linked_attempts"] == 1
                )
                case = queue(db, NORTH, data)["cases"][0]["case_id"]
                url = f"{API}/cases/{case}?analysis_id={report['analysis_id']}"
                response = measure("query", partial(client.get, url))
                assert response.status_code == 200 and len(response.json()["evidence"]) == 100
        for name, rows in samples.items():
            print(
                name,
                "ms, statements, cursor ms",
                [tuple(round(x, 2) for x in row) for row in rows],
                "warm median ms",
                round(statistics.median(r[0] for r in rows[1:]), 2),
            )
        high = next(
            s for s in Path("/proc/self/status").read_text().splitlines() if s.startswith("VmHWM:")
        )
        print("Peak runner RSS KiB", int(high.split()[1]), "errors 0")
    finally:
        sa.event.remove(db, "before_cursor_execute", before)
        sa.event.remove(db, "after_cursor_execute", after)
