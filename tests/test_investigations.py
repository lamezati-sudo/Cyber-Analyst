import json
import unittest
from dataclasses import replace

from backend.detection.engine import evaluate, policy
from backend.detection.explore import demo, project
from benchmarks.detection.generate import cases


class InvestigationTests(unittest.TestCase):
    def test_findable(self):
        b = demo()
        doc = project(b, evaluate(b, policy()))
        keys = {(x["kind"], x["term"]) for x in doc["index"]}
        for pair in (
            ("ip", "10.22.0.15"),
            ("device", "laptop-15"),
            ("account", "asha"),
            ("event", "c1"),
            ("resource", "reports/01.csv"),
            ("alert", "r5"),
        ):
            self.assertIn(pair, keys)
        self.assertTrue(
            all(edge["refs"] and set(edge["refs"]) <= set(doc["records"]) for edge in doc["edges"])
        )
        self.assertTrue(
            all(
                edge["method"] and edge["confidence"] and edge["start"] and "conflicts" in edge
                for edge in doc["edges"]
            )
        )
        self.assertTrue(any(e["kind"] == "device sign-in" for e in doc["edges"]))
        self.assertFalse(
            any(
                e["kind"] == "device sign-in"
                for e in project(b, evaluate(b, policy()))["edges"]
                if "E2" in e["refs"]
            )
        )
        self.assertEqual(doc["impact"]["coverage"], "covered")
        self.assertEqual(doc["account"], "Asha")
        self.assertEqual(len(doc["findings"]), 5)
        self.assertEqual((len(doc["records"]), len(doc["edges"])), (49, 14))
        self.assertTrue(all(e["end"] >= e["start"] for e in doc["edges"]))
        self.assertTrue(all(x["ref"] in doc["records"] for x in doc["index"]))
        self.assertEqual(
            doc, project(replace(b, cloud=b.cloud * 2, hosts=b.hosts * 2), evaluate(b, policy()))
        )
        self.assertEqual(doc["records"]["C1"]["fields"]["outcome"], "success")
        self.assertEqual(doc["records"]["C25"]["fields"]["outcome"], "denied")

    def test_registry_must_be_current_unique_and_scoped(self):
        b = demo()
        item = next(e for e in b.cloud if e.ref == "I1")
        for fields in (
            dict(tenant="unrelated"),
            dict(end="2027-01-04T02:11:00Z"),
            dict(device="other"),
        ):
            changed = replace(item, data=dict(item.data, **fields))
            altered = replace(b, cloud=[changed if row.ref == "I1" else row for row in b.cloud])
            self.assertFalse(
                any(
                    edge["kind"] == "device sign-in"
                    for edge in project(altered, evaluate(altered, policy()))["edges"]
                )
            )
        conflict = replace(item, ref="I2", native="another", data=dict(item.data, endpoint="other"))
        altered = replace(b, cloud=[*b.cloud, conflict])
        self.assertFalse(
            any(
                edge["kind"] == "device sign-in"
                for edge in project(altered, evaluate(altered, policy()))["edges"]
            )
        )

    def test_conservative_projections(self):
        for n, b in enumerate(cases(), 1):
            d = project(b, evaluate(b, policy()))
            for token in ("accessKeyId", "ASIA", "CommandLine", "secretAccessKey", "sessionToken"):
                self.assertNotIn(token, json.dumps(d))
            self.assertFalse(any(e["kind"] == "device sign-in" for e in d["edges"]))
            if n == 4:
                self.assertTrue(
                    any(e["conflicts"] and e["confidence"] == "conflicted" for e in d["edges"])
                )
            if n == 13:
                self.assertEqual(d["findings"][1]["details"]["tickets"], ["J1"])
                self.assertIn("No compromise", d["assessment"])
            if n == 12:
                self.assertIsNone(d["impact"]["requests"])
