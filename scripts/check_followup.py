"""Verify saved report bytes and queue state across the W2 follow-up exercise."""

import json
import os
import subprocess

from check_stack import SESSION, Browser, require
from demo_followup import EARLY, LATE, load_control
from lab_cli import ROOT, invoke


def reports(browser, case, analysis, report_id=None):
    def fetch(kind, key):
        body = dict(analysis_id=analysis, format=kind)
        if key:
            body["report_id"] = key
        return browser.request(f"/api/v1/cases/{case}/exports", [200], method="POST", body=body)

    data = fetch("json", report_id)
    key = json.loads(data)["report_id"]
    return key, data, fetch("markdown", key)


def review(dataset, cutoff, reason):
    report = invoke("case", dataset, "--as-of", cutoff, "--json")[0]
    counts = report["counts"]
    require(report["reason"] == reason, "Unexpected route decision")
    require(counts["successful_reads"] == 1, "Lost the independent read")
    require(counts["linked_reads"] == counts["escalations"] == 0, "Unexpected attribution")
    require(
        counts["denied_attempts"] == counts["linked_attempts"] == int(cutoff == LATE),
        "Unexpected SDK outcome",
    )
    return report["analysis_id"]


def check():
    require(os.getenv("COMPOSE_PROJECT_NAME") == "cyber-analyst-ci", "Disposable CI project only")
    env = dict(
        line.split("=", 1) for line in (ROOT / ".env").read_text().splitlines() if "=" in line
    )
    password = env["NORTH_PASSWORD"]
    w2 = invoke("import", "569fc6a88dab3247")["dataset_id"]
    control = load_control(password)
    browser = Browser("http://127.0.0.1:" + os.getenv("LAB_PORT", env["LAB_PORT"]))
    browser.login(dict(username="north", password=password))
    before = {}
    try:
        for dataset in (w2, control):
            analysis = review(dataset, EARLY, "request_id_mismatch")
            queue = invoke("queue", dataset)
            (case,) = [c["case_id"] for c in queue["cases"] if c["rule"] == "collection"]
            if dataset == w2:
                require(queue["updates"] == len(queue["cases"]) == 2, "Unexpected W2 updates")
            else:
                require(
                    len(queue["cases"]) == 1 and queue["updates"] in (1, 2),
                    "Unexpected control updates",
                )
            before[dataset] = queue, case, analysis, reports(browser, case, analysis)

        latest = review(control, LATE, "matched_denial")
        # One legitimate transition closes the coverage question on this same case.
        _, case, first, pair = before[control]
        queue = invoke("queue", control)
        (entry,) = queue["cases"]
        require(
            queue["updates"] == entry["sequence"] == 2
            and entry["case_id"] == case
            and entry["analysis_id"] == latest
            and entry["disposition"] == "operation_observed",
            "Expected one material update for the late denial",
        )
        before[control] = queue, case, first, pair
        subprocess.run(
            ["node", "frontend/followup-smoke.mjs", before[control][2], latest],
            cwd=ROOT,
            check=True,
        )
        require(review(control, LATE, "matched_denial") == latest, "Unstable later cutoff")
        for dataset, (queue, case, analysis, pair) in before.items():
            require(review(dataset, EARLY, "request_id_mismatch") == analysis, "Changed cutoff")
            require(invoke("queue", dataset) == queue, "Queue changed on replay or review")
            require(reports(browser, case, analysis, pair[0]) == pair, "Prior report bytes changed")
        print("W2 and control preserved both report formats, queue entries and zero escalations.")
    finally:
        browser.request(SESSION, [204], method="DELETE")


if __name__ == "__main__":
    check()
