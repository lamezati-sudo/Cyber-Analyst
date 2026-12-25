"""Verify offline lock provenance and list pinned packages without dependency installs."""

import argparse
import json
import re
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]


def inventory() -> dict[str, dict[str, str]]:
    web = json.loads((ROOT / "frontend/package.json").read_bytes())
    lock = json.loads((ROOT / "frontend/package-lock.json").read_bytes())
    assert lock["lockfileVersion"] == 3
    packages = lock["packages"]
    for group in ("dependencies", "devDependencies"):
        assert web[group] == packages[""][group]
    npm = {}
    for name, entry in packages.items():
        if name:
            assert entry["resolved"].startswith("https://registry.npmjs.org/")
            assert re.fullmatch(r"sha512-[A-Za-z0-9+/]{86}==", entry["integrity"])
            npm[name.removeprefix("node_modules/")] = entry["version"]
    backend = tomllib.loads((ROOT / "backend/uv.lock").read_text(encoding="utf-8"))
    project = tomllib.loads((ROOT / "backend/pyproject.toml").read_text(encoding="utf-8"))
    assert backend["requires-python"].replace(" ", "") == project["project"][
        "requires-python"
    ].replace(" ", "")
    python = {}
    for package in backend["package"]:
        if package["name"] == project["project"]["name"]:
            assert package["source"] == {"virtual": "."}
            continue
        assert package["source"] == {"registry": "https://pypi.org/simple"}
        assert package["wheels"]
        for artifact in [*package["wheels"], *([package["sdist"]] if "sdist" in package else [])]:
            assert artifact["url"].startswith("https://files.pythonhosted.org/")
            assert re.fullmatch(r"sha256:[0-9a-f]{64}", artifact["hash"])
        python[package["name"]] = package["version"]
    fixtures = {}
    for row in (ROOT / "requirements.txt").read_text(encoding="utf-8").splitlines():
        if row and not row.startswith("#"):
            assert re.fullmatch(r"[a-zA-Z0-9_.-]+==[0-9A-Za-z.]+", row)
            name, version = row.split("==")
            fixtures[name] = version
    assert fixtures and python and npm
    return {"backend": python, "frontend": npm, "fixtures": fixtures}


if __name__ == "__main__":
    parser = argparse.ArgumentParser()
    parser.add_argument("--list", action="store_true")
    data = inventory()
    if parser.parse_args().list:
        print(json.dumps(data, sort_keys=True, indent=2))
    else:
        print("Locked package entries", {name: len(items) for name, items in data.items()})
