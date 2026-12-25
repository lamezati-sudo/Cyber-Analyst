"""Check the rendered Compose boundaries without logging credentials."""

import json
import subprocess
from pathlib import Path
from tempfile import TemporaryDirectory

from setup_lab import NAMES, initialize


def verify() -> None:
    with TemporaryDirectory() as directory:
        path = Path(directory) / ".env"
        assert initialize(path)
        original = path.read_text()
        assert not initialize(path) and path.read_text() == original
        settings = dict(line.split("=", 1) for line in original.splitlines())
        values = {settings[name] for name in NAMES}
        assert len(values) == len(NAMES) and all(len(value) >= 32 for value in values)
    raw = subprocess.check_output(
        [
            "docker",
            "compose",
            "--profile",
            "test",
            "--profile",
            "tools",
            "config",
            "--format",
            "json",
        ],
        cwd=Path(__file__).resolve().parents[1],
    )
    config = json.loads(raw)
    services = config["services"]
    assert [k for k, v in services.items() if v.get("ports")] == ["web"]
    (port,) = services["web"]["ports"]
    assert port["host_ip"] == "127.0.0.1" and int(port["target"]) == 8080
    for network in ("database", "testing"):
        assert config["networks"][network]["internal"]
    for name, networks in {
        "db": {"database"},
        "bootstrap": {"database"},
        "importer": {"database"},
        "api": {"gateway", "database"},
        "web": {"gateway"},
        "test": {"testing"},
        "test-db": {"testing"},
    }.items():
        assert set(services[name]["networks"]) == networks, name
    assert not services["test-db"].get("volumes")
    assert "/var/lib/postgresql/data" in services["test-db"]["tmpfs"]
    db = services["db"]["environment"]
    api = services["api"]["environment"]
    seed = services["bootstrap"]["environment"]
    importer = services["importer"]["environment"]
    assert (
        importer["DB_USER"] == "lab_import"
        and importer["DB_PASSWORD"] == seed["DB_IMPORT_PASSWORD"]
    )
    assert all(mount["read_only"] for mount in services["importer"]["volumes"])
    assert {m["target"] for m in services["importer"]["volumes"]} == {
        "/contracts/manifest.schema.json",
        "/contracts/event.schema.json",
        "/contracts/lab-policy.json",
        "/contracts/policy.schema.json",
        "/examples",
        "/bundles",
    }
    assert not services["web"].get("environment")
    for name in ("api", "web", "bootstrap"):
        assert not services[name].get("volumes")
    for name in ("api", "bootstrap", "importer"):
        assert services[name]["read_only"] and "ALL" in services[name]["cap_drop"]
        assert "no-new-privileges:true" in services[name]["security_opt"]
    assert {key for key in api if "PASSWORD" in key} == {"DB_PASSWORD"}
    assert {key for key in importer if "PASSWORD" in key} == {"DB_PASSWORD"}
    assert api["LAB_ORIGIN"] == "http://127.0.0.1:" + str(port["published"])
    assert not services["db"].get("ports")
    assert set(config["volumes"]) == {"lab-data"}
    test = services["test-db"]["environment"]
    assert api["DB_USER"] == "lab_api" and api["DB_PASSWORD"] == db["DB_APP_PASSWORD"]
    assert "NORTH_PASSWORD" not in api and "SOUTH_PASSWORD" not in api
    assert test["POSTGRES_DB"] == "lab_test" and db["POSTGRES_DB"] == "lab"
    passwords = {
        api["DB_PASSWORD"],
        importer["DB_PASSWORD"],
        db["POSTGRES_PASSWORD"],
        test["POSTGRES_PASSWORD"],
        seed["NORTH_PASSWORD"],
        seed["SOUTH_PASSWORD"],
    }
    assert len(passwords) == 6 and all(len(value) >= 24 for value in passwords)
    print("Generated secrets, port binding, network and storage checks passed.")


if __name__ == "__main__":
    verify()
