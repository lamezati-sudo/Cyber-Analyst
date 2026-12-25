"""Smoke test the running synthetic lab. Only cycle the dedicated CI project."""

import argparse
import json
import os
import subprocess
import time
from http.cookiejar import CookieJar
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import HTTPCookieProcessor, ProxyHandler, Request, build_opener

ROOT = Path(__file__).resolve().parents[1]
READY = "/health/ready"
ME = "/api/v1/me"
SESSION = "/api/v1/session"


def require(ok: bool, message: str) -> None:
    if not ok:
        raise RuntimeError(message)


def compose(*args: str) -> None:
    subprocess.run(["docker", "compose", *args], cwd=ROOT, check=True)


class Browser:
    def __init__(self, origin: str):
        self.origin = origin
        self.opener = build_opener(ProxyHandler({}), HTTPCookieProcessor(CookieJar()))

    def request(self, path, expected, *, method="GET", body=None):
        request = Request(
            self.origin + path,
            data=json.dumps(body).encode() if body else None,
            headers={"Origin": self.origin, "Content-Type": "application/json"},
            method=method,
        )
        try:
            reply = self.opener.open(request, timeout=10)
        except HTTPError as error:
            reply = error
        with reply:
            require(reply.status in expected, f"{method} request returned {reply.status}")
            return reply.read()

    def wait_ready(self):
        for _ in range(60):
            try:
                require(self.request(READY, [204]) == b"", "Expected empty readiness")
                return
            except (RuntimeError, URLError, OSError):
                time.sleep(1)
        raise RuntimeError("Readiness timed out")

    def login(self, credentials, expected=204):
        self.request(SESSION, [expected], method="POST", body=credentials)

    def workspace(self):
        member = json.loads(self.request(ME, [200]))
        require(len(member["workspaces"]) == 1, "Unexpected workspace count")
        org = member["workspaces"][0]["id"]
        return f"/api/v1/organizations/{org}/datasets"


def check(cycle: bool) -> None:
    settings = dict(
        line.split("=", 1)
        for line in (ROOT / ".env").read_text().splitlines()
        if "=" in line and not line.startswith("#")
    )
    port = int(os.getenv("LAB_PORT", settings["LAB_PORT"]))
    origin = f"http://127.0.0.1:{port}"
    if cycle:
        require(
            os.getenv("COMPOSE_PROJECT_NAME") == "cyber-analyst-ci",
            "Use only the disposable cyber-analyst-ci project for --cycle",
        )
    north, south = Browser(origin), Browser(origin)
    north.wait_ready()
    require(b"Sign in" in north.request("/", [401]), "Missing sign-in challenge")
    north.request(ME, [401])
    north.request("/api/v1/organizations/00000000-0000-0000-0000-000000000000/datasets", [401])
    north.request("/docs", [401, 404])
    north.login({"username": "north", "password": "invalid"}, 401)
    north.request(ME, [401])
    credentials = {"username": "north", "password": settings["NORTH_PASSWORD"]}
    north.login(credentials)
    require(b'id="root"' in north.request("/", [200]), "Missing workspace shell")
    south.login({"username": "south", "password": settings["SOUTH_PASSWORD"]})
    first, second = north.workspace(), south.workspace()
    require(first != second, "Accounts share a workspace")
    (one,) = [r for r in json.loads(north.request(first, [200])) if r["case_label"] == "Case 014"]
    (two,) = [r for r in json.loads(south.request(second, [200])) if r["case_label"] == "Case 014"]
    require(
        one["case_label"] == two["case_label"] == "Case 014" and one["id"] == two["id"],
        "Expected overlapping synthetic dataset identifiers",
    )
    require(
        one["summary"] == "Portal summary request" and two["summary"] == "Statement export review",
        "Unexpected dataset",
    )
    north.request(second, [404])
    south.request(first, [404])
    south.request(SESSION, [204], method="DELETE")
    south.request(ME, [401])
    print("Readiness, login, isolation and logout passed.", flush=True)
    if cycle:
        compose("restart", "db", "api", "web")
        north.wait_ready()
        require(north.workspace() == first, "Session lost across restart")
        north.request(second, [404])
        try:
            compose("stop", "db")
            require(north.request(READY, [503]) == b"", "Readiness disclosed details")
            north.request(ME, [503])
            north.request(first, [503])
            north.request("/", [500, 503])
            south.login(credentials, 503)
        finally:
            compose("start", "db")
        north.wait_ready()
        require(north.workspace() == first, "Workspace unavailable after recovery")
        south.request(ME, [401])
        print("Restart, database outage and recovery passed.")
    north.request(SESSION, [204], method="DELETE")


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--cycle", action="store_true", help="Restart services and stop the CI database"
    )
    check(parser.parse_args().cycle)
