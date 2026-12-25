"""Prepare matched fictional timelines and single-dataset assisted review labs."""

import argparse
import base64
import hashlib
import html
import json
import os
import re
import shutil
from datetime import datetime
from getpass import getpass
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
CASES = {"A": "afa2e416834b5d60", "B": "569fc6a88dab3247"}
CUTOFF = "2027-01-04T10:08:00Z"
VISIBLE = set(
    "action advisory bucket build component decision digest edge_id environment interaction_id "
    "outcome region request_id route rule_action sdk_request_id service status valid_from valid_to".split()
)


def records(case: str) -> list[dict]:
    """Use only the fixed public bundles. Never read a scoring key."""
    directory = ROOT / "fixtures" / "public" / CASES[case]
    manifest = json.loads((directory / "manifest.json").read_bytes())
    data = (directory / "events.jsonl").read_bytes()
    rows = [json.loads(line) for line in data.splitlines()]
    (entry,) = manifest["files"]
    if (
        manifest["dataset_id"] != CASES[case]
        or entry["sha256"] != hashlib.sha256(data).hexdigest()
        or entry["count"] != len(rows)
        or len(rows) != 6
        or any(
            datetime.fromisoformat(r["available_at"]) > datetime.fromisoformat(CUTOFF) for r in rows
        )
    ):
        raise ValueError("Review inputs changed. Recheck the protocol before proceeding.")
    return sorted(rows, key=lambda row: (row["event_time"], row["available_at"], row["id"]))


def card(row: dict) -> str:
    """Show only the public exercise subset of the evidence drawer's field list."""
    fields = {"producer": row["producer"], "record ID": row["id"]}
    fields.update((key, value) for key, value in row["data"].items() if key in VISIBLE)
    lines = "".join(
        f"<dt>{html.escape(key)}</dt><dd>{html.escape(str(value)) if value is not None else 'Open'}</dd>"
        for key, value in fields.items()
    )
    return (
        f"<article><h2>{html.escape(row['source'])}</h2>"
        f"<p>Occurred {html.escape(row['event_time'])} · Received {html.escape(row['available_at'])}</p>"
        f"<dl>{lines}</dl></article>"
    )


def prepare(destination: Path) -> None:
    template = Path(__file__).with_name("review_timeline.html").read_text(encoding="utf-8")
    script = template.split("<script>")[1].split("</script>")[0]
    digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
    template = template.replace("@HASH@", digest)
    pages = {
        name: template.replace("@CASE@", name).replace(
            "@RECORDS@", "\n".join(card(row) for row in records(name))
        )
        for name in CASES
    }
    destination.mkdir(mode=0o700)
    shutil.copyfile(ROOT / "docs/evaluation/reviewer-brief.md", destination / "brief.md")
    for name, page in pages.items():
        (destination / f"{name}.html").write_text(page, encoding="utf-8", newline="\n")


def load(case: str) -> None:
    """Populate only an isolated study project. The facilitator types the local password."""
    project = os.getenv("COMPOSE_PROJECT_NAME", "")
    if not re.fullmatch(r"review-[a-z0-9]+-" + case.lower(), project) or os.getenv(
        "LAB_BUNDLE_ROOT"
    ):
        raise ValueError("Use the designated review project with default public inputs")
    port = int(os.environ["LAB_PORT"])
    expected = {row["id"] for row in records(case)}
    folder = ROOT / "fixtures" / "public" / CASES[case]
    manifest = hashlib.sha256((folder / "manifest.json").read_bytes()).hexdigest()
    digests = {
        json.loads(line)["id"]: hashlib.sha256(line).hexdigest()
        for line in (folder / "events.jsonl").read_bytes().splitlines(keepends=True)
    }
    from check_stack import SESSION, Browser
    from lab_cli import run_cli

    password = getpass("Local north password: ")
    browser = Browser(f"http://127.0.0.1:{port}")
    browser.login({"username": "north", "password": password})
    try:
        receipt = run_cli("north", password, "import", CASES[case])
        dataset = receipt["dataset_id"]
        report = run_cli("north", password, "case", dataset, "--as-of", CUTOFF, "--json")[0]
        queue = json.loads(browser.request("/api/v1/cases", [200]))
        if queue["next_cursor"] or {item["dataset_id"] for item in queue["items"]} != {dataset}:
            raise RuntimeError("Use a fresh single-dataset review project")
        entry = next(
            item for item in queue["items"] if item["analysis_id"] == report["analysis_id"]
        )
        path = f"/api/v1/cases/{entry['case_id']}?analysis_id={entry['analysis_id']}"
        saved = json.loads(browser.request(path, [200]))
        if (
            datetime.fromisoformat(saved["as_of"]) != datetime.fromisoformat(CUTOFF)
            or {row["source_id"] for row in saved["evidence"]} != expected
            or len(saved["evidence"]) != len(expected)
        ):
            raise RuntimeError("The assisted view and baseline do not share the same observations")
        # The matched exercises reuse event IDs. Compare the bytes behind each ID too.
        binding = f"?case_id={entry['case_id']}&analysis_id={entry['analysis_id']}"
        for row in saved["evidence"]:
            url = "/api/v1/evidence/" + row["raw_reference"] + binding
            detail = json.loads(browser.request(url, [200]))
            if (
                detail["manifest_digest"] != manifest
                or detail["digest"] != digests[row["source_id"]]
            ):
                raise RuntimeError("Evidence differs from the assigned exercise")
    finally:
        browser.request(SESSION, [204], method="DELETE")
    print(f"Case {case} ready on port {port}. Six matching records at {CUTOFF}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    actions = parser.add_subparsers(required=True, dest="action")
    actions.add_parser("prepare").add_argument("destination", type=Path)
    actions.add_parser("load").add_argument("case", choices=CASES)
    options = parser.parse_args()
    if options.action == "prepare":
        prepare(options.destination)
    else:
        load(options.case)
