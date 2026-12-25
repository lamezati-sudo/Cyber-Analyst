"""Technical checks with fictional records. These are never participant results."""

import base64
import copy
import csv
import hashlib
import json
import os
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from scripts import review_kit as kit
from scripts import review_results as results


class Handouts(unittest.TestCase):
    def test_separate_neutral_kit(self):
        with tempfile.TemporaryDirectory() as root:
            folder = Path(root) / "kit"
            kit.prepare(folder)
            self.assertEqual({p.name for p in folder.iterdir()}, {"brief.md", "A.html", "B.html"})
            with self.assertRaises(FileExistsError):
                kit.prepare(folder)
            for case in kit.CASES:
                text = (folder / f"{case}.html").read_text(encoding="utf-8")
                rows = kit.records(case)
                self.assertEqual(text.count("<article>"), 6)
                for row in rows:
                    self.assertEqual(text.count(row["id"]), 1)
                script = text.split("<script>")[1].split("</script>")[0]
                digest = base64.b64encode(hashlib.sha256(script.encode()).digest()).decode()
                self.assertIn(f"script-src 'sha256-{digest}'", text)
                for term in (
                    "client_ip",
                    "demo-07.pdf",
                    "portal-reader",
                    "demo-01",
                    "matched_success",
                    "request_id_mismatch",
                    "expected-v1",
                    "W01",
                    "W02",
                    *kit.CASES.values(),
                ):
                    self.assertNotIn(term, text)
            a, b = kit.records("A"), kit.records("B")
            self.assertNotEqual(a, b)
            for case in (a, b):
                (attempt,) = [r for r in case if r["source"] == "application"]
                (cloud,) = [r for r in case if r["source"] == "cloudtrail"]
                for key in ("account", "role", "key"):
                    self.assertEqual(attempt["data"][key], cloud["data"][key])
                del attempt["data"]["sdk_request_id"]
            self.assertEqual(a, b)

    def test_reject_changed_and_future_records(self):
        with tempfile.TemporaryDirectory() as root:
            relative = Path("fixtures/public") / kit.CASES["A"]
            test = Path(root) / relative
            test.mkdir(parents=True)
            raw = (kit.ROOT / relative / "events.jsonl").read_bytes()
            modified = raw.replace(b"10:08:00Z", b"10:08:01Z")
            self.assertNotEqual(raw, modified)
            (test / "events.jsonl").write_bytes(modified)
            manifest = json.loads((kit.ROOT / relative / "manifest.json").read_bytes())
            with patch.object(kit, "ROOT", Path(root)):
                for payload in (raw, modified):
                    manifest["files"][0]["sha256"] = hashlib.sha256(payload).hexdigest()
                    (test / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
                    with self.assertRaises(ValueError):
                        kit.records("A")

    def test_inert_and_isolated(self):
        record = copy.deepcopy(kit.records("A")[0])
        record["data"]["service"] = "<img src=x>"
        record["data"]["other"] = "MARKER"
        page = kit.card(record)
        self.assertIn("&lt;img src=x&gt;", page)
        self.assertNotIn("MARKER", page)
        for project in ("cyber-analyst", "review-study-b", ""):
            with (
                patch.dict(os.environ, {"COMPOSE_PROJECT_NAME": project}),
                self.assertRaises(ValueError),
            ):
                kit.load("A")


def mock_trial(person=1, period=1, **changes):
    case, mode = results.SCHEDULE[(person - 1) % 4][period - 1]
    row = {
        "reviewer": f"R{person:03d}",
        "role": "student",
        "consent": "yes",
        "period": str(period),
        "case": case,
        "mode": mode,
        "prep_s": "60",
        "work_s": "80",
        "status": "submitted",
        "inspected": "application cloudtrail gateway waf",
        **dict.fromkeys(results.FACTS, "1"),
        **dict.fromkeys(results.ERRORS, "0"),
    }
    return {**row, **changes}


class TrialScoring(unittest.TestCase):
    def test_order_balances_each_period(self):
        for i in range(2):
            self.assertEqual(len({sequence[i] for sequence in results.SCHEDULE}), 4)
        self.assertEqual(results.read(results.SHEET), {"reviewers": 0, "trials": 0, "groups": {}})

    def test_paired_times_do_not_reward_incorrect_answers(self):
        rows = [
            mock_trial(),
            mock_trial(period=2, work_s="95"),
            mock_trial(2, 1, link="0", unsupported_link="1"),
            mock_trial(2, 2, status="timeout", work_s="480"),
            mock_trial(3, 1, role="practitioner", status="incomplete"),
        ]
        with tempfile.TemporaryDirectory() as root:
            file = Path(root) / "mock.csv"
            with file.open("w", encoding="utf-8", newline="") as stream:
                writer = csv.DictWriter(stream, fieldnames=list(rows[0]))
                writer.writeheader()
                writer.writerows(rows)
            report = results.read(file)
        self.assertNotIn("R001", json.dumps(report))
        students = report["groups"]["student"]
        self.assertEqual(students["pairs"], 2)
        self.assertEqual(students["both_correct"], 1)
        self.assertEqual(students["median_assisted_minus_timeline_seconds"], 15)
        self.assertEqual(students["assisted"]["missed"]["link"], 1)
        self.assertEqual(students["assisted"]["unsupported_link"], 1)
        self.assertEqual(students["timeline"]["timeouts"], 1)
        self.assertIsNone(
            report["groups"]["practitioner"]["median_assisted_minus_timeline_seconds"]
        )

    def test_invalid_trials_stop_reporting(self):
        for change in (
            {"consent": "no"},
            {"reviewer": "name"},
            {"case": "B"},
            {"status": "timeout"},
            {"work_s": "481"},
            {"inspected": "other"},
            {"unsupported_impact": ""},
        ):
            with self.assertRaises(ValueError):
                results.summarize([mock_trial(**change)])
        with self.assertRaises(ValueError):
            results.summarize([mock_trial(), mock_trial()])
        with self.assertRaises(ValueError):
            results.summarize([mock_trial(), mock_trial(period=2, role="instructor")])
