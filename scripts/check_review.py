"""Compare real authenticated API decisions with the restricted CLI."""

import json
import os
from datetime import datetime

from check_stack import SESSION, Browser
from lab_cli import ROOT, invoke


def main():
    if os.getenv("COMPOSE_PROJECT_NAME") != "cyber-analyst-ci":
        raise RuntimeError("Use the disposable Compose project")
    env = dict(
        line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line
    )
    port = int(os.getenv("LAB_PORT", env["LAB_PORT"]))
    browser = Browser(f"http://127.0.0.1:{port}")
    browser.login({"username": "north", "password": env["NORTH_PASSWORD"]})
    try:
        queue = json.loads(browser.request("/api/v1/cases", [200]))["items"]
        for signal in ("web", "cloud"):
            item = next(q for q in queue if q["first_signal"] == signal)
            case_id = item["case_id"]
            analysis = item["analysis_id"]
            report = invoke("replay", item["dataset_id"], analysis)["report"]
            path = f"/api/v1/cases/{case_id}"
            api = json.loads(browser.request(path + "?analysis_id=" + analysis, [200]))
            timeline = json.loads(
                browser.request(path + "/timeline?analysis_id=" + analysis, [200])
            )
            assert datetime.fromisoformat(report["as_of"]) == datetime.fromisoformat(api["as_of"])
            for field in (
                "decision",
                "reason",
                "next_record",
                "claims",
                "counts",
                "rule_version",
                "catalog_version",
                "analysis_id",
            ):
                assert api[field] == report[field]
            assert timeline["analysis_id"] == analysis and timeline["as_of"] == api["as_of"]
            assert sorted(e["raw_reference"] for e in timeline["items"]) == sorted(
                e["raw_reference"] for e in report["evidence"]
            )
        print("Published web and cloud decisions matched restricted CLI replay.")
    finally:
        browser.request(SESSION, [204], method="DELETE")


if __name__ == "__main__":
    main()
