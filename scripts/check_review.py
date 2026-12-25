"""Compare real authenticated API decisions with the restricted CLI."""

import argparse
import json
import os
from datetime import datetime

from check_stack import SESSION, Browser
from lab_cli import ROOT, invoke


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument(
        "--record", action="store_true", help="Replace the reviewed, synthetic W6 example only"
    )
    args = parser.parse_args()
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
            # The restricted CLI creates the same pair as the authenticated browser.
            cli = invoke("export", case_id, analysis)
            exported = json.loads(
                browser.request(
                    path + "/exports",
                    [200],
                    method="POST",
                    body=dict(analysis_id=analysis, format="json"),
                )
            )
            assert cli == exported
            assert exported["scope"]["analysis_id"] == analysis
            refs = {r["ref"]: r["raw_reference"] for r in report["evidence"]}
            assert exported["claims"] == {
                k: [refs[r] for r in v] for k, v in report["claims"].items()
            }
            for key in ("decision", "reason", "counts", "next_record", "limits"):
                assert exported[key] == report[key]
            md = browser.request(
                path + "/exports",
                [200],
                method="POST",
                body=dict(analysis_id=analysis, format="markdown", report_id=cli["report_id"]),
            )
            assert cli["report_id"].encode() in md and report["decision"].encode() in md
            assert md == invoke(
                "export", case_id, analysis, "--format", "markdown", "--report", cli["report_id"]
            )
            if args.record and signal == "web":
                assert cli["reason"] == "conflicting_mapping" and not cli["analyst_assessments"]
                assert not any(
                    m in md for m in (b"SECRET_NOTE", b"PRIVATE-", b"demo-07.pdf", b"client_ip")
                )
                (ROOT / "docs" / "evaluation" / "handoff.md").write_bytes(md)
            invoke("export", case_id, analysis, user="south", denied=True)
        print(
            "Published web and cloud decisions and both redacted exports matched restricted CLI replay."
        )
    finally:
        browser.request(SESSION, [204], method="DELETE")


if __name__ == "__main__":
    main()
