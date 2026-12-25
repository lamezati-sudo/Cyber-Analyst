"""P15. Real database and authenticated HTTP checks on the disposable CI stack."""

import json
import os
import re
import secrets
import subprocess
from uuid import uuid4

from check_stack import SESSION, Browser
from detection_lab import ROOT, publish


def execute(service, command, data):
    result = subprocess.run(
        ["docker", "compose", "exec", "-T", service, *command],
        cwd=ROOT,
        input=data.encode(),
        capture_output=True,
        check=True,
    )
    return result.stdout.decode().strip()


def sql(query):
    return execute(
        "db", ["psql", "-U", "postgres", "-d", "lab", "-XqAt", "-v", "ON_ERROR_STOP=1"], query
    )


def check():
    if os.getenv("COMPOSE_PROJECT_NAME") != "cyber-analyst-ci":
        raise RuntimeError("Disposable CI project only")
    env = dict(
        line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line
    )
    origin = "http://127.0.0.1:" + os.getenv("LAB_PORT", env["LAB_PORT"])
    north = env["NORTH_PASSWORD"]
    identifier = uuid4()
    other = "tester" + identifier.hex[:10]
    password = secrets.token_urlsafe(32)
    encoded = execute(
        "api",
        [
            "python",
            "-c",
            "import sys; from argon2 import PasswordHasher; print(PasswordHasher().hash(sys.stdin.read()))",
        ],
        password,
    )
    if not re.fullmatch(r"[\w$=,+/.-]+", encoded):
        raise ValueError("Unexpected password format")

    def save(name, pwd, n):
        result = publish(name, pwd, n, collision=n in (2, 3))
        assert not result.returncode, "Save failed"
        assert all(
            s not in result.stdout + result.stderr
            for s in (pwd.encode(), b"ASIA", b"accessKeyId", b"secretAccessKey", b"sessionToken")
        )
        return json.loads(result.stdout)

    try:
        sql(f"""BEGIN;
        INSERT INTO users(id,username,display_name,password_hash)
        VALUES ('{identifier}', '{other}', 'CI fixture', '{encoded}');
        INSERT INTO memberships(organization_id,user_id,role)
        SELECT m.organization_id,'{identifier}','analyst' FROM memberships m
        JOIN users u ON m.user_id=u.id WHERE u.username='south';
        COMMIT;""")
        denied = publish("south", env["SOUTH_PASSWORD"], 3, True)
        assert denied.returncode == 2 and not denied.stdout
        a = save("north", north, 2)
        b = save(other, password, 3)
        assert a["dataset"] == b["dataset"] and a["analysis"] == b["analysis"]
        assert dict(a, replay=True) == save("north", north, 2)
        assert dict(b, replay=True) == save(other, password, 3)
        assert (
            sql(f"""SELECT count(*),count(DISTINCT organization_id)
           FROM decision_snapshots WHERE dataset_id='{a["dataset"]}' AND analysis_id='{a["analysis"]}';
           SELECT count(*),count(DISTINCT organization_id) FROM findings WHERE dataset_id='{a["dataset"]}';""").splitlines()
            == ["2|2", "2|1"]
        )
        path = "/api/v1/detections/" + a["dataset"]
        Browser(origin).request(path, [401])
        for name, pwd, expected, account, extra in (
            ("north", north, a, "unresolved", 0),
            (other, password, b, "Ben", 1),
        ):
            client = Browser(origin)
            client.login(dict(username=name, password=pwd))

            def read(suffix="", browser=client):
                return json.loads(browser.request(path + suffix, [200]))

            root = "/api/v1/investigations"
            details = json.loads(client.request(root + "/" + a["dataset"], [200]))
            assert ("T1" in details["records"]) == bool(extra)
            runs = json.loads(
                client.request(
                    root
                    + "?kind=event&term=T1&start=2027-01-04T01:00:00Z&end=2027-01-04T03:00:00Z",
                    [200],
                )
            )["runs"]
            assert any(r["dataset"] == a["dataset"] for r in runs) == bool(extra)
            report = read()
            assert report == expected["review"] and report["count"] == 35 + extra
            assert report["account"] == account and len(report["findings"]) == 2 * extra
            assert report["impact"]["distinct_keys"] == 24 and report["impact"]["denied"] == 4
            assert read("?q=issuance")["count"] == extra and read("?q=denied")["count"] == 4
            assert read("?ref=C1")["evidence"][0]["outcome"] == "success"
            if extra:
                assert read("?ref=T1")["evidence"][0]["kind"] == "issuance"
            else:
                assert all(e["ref"] != "T1" for e in report["evidence"])
                client.request(path + "?ref=T1", [404])
                client.request(path + "?workspace=other", [422])
            client.request(SESSION, [204], method="DELETE")
        demo = save("north", north, 13)["review"]
        assert demo["findings"][1]["details"]["tickets"] == ["J1"] and demo["impact"]["denied"] == 4
    finally:
        sql(f"""UPDATE users SET active=false,password_hash='disabled' WHERE id='{identifier}';
             DELETE FROM memberships WHERE user_id='{identifier}';""")
    print(
        "P15 matched colliding IDs, replay, authorized reports, counts, search and evidence. P13 saved."
    )


if __name__ == "__main__":
    check()
