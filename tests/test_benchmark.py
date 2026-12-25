"""Host-only checks for denominator construction and the reference methods."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from scripts import benchmark as bench


class Benchmark(unittest.TestCase):
    def setUp(self):
        scratch = TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)

    def test_blind_inputs_and_repeated_variants(self):
        pairs = list(bench.suite(self.root))
        self.assertEqual(len(pairs), 33)
        self.assertEqual(sum(len(t["cutoffs"]) for t, _ in pairs), 70)
        self.assertEqual(len({t["bundle"] for t, _ in pairs}), 33)
        for task, spec in pairs:
            self.assertEqual(set(task), {"bundle", "cutoffs", "extended", "overlap"})
            folder = self.root / task["bundle"]
            self.assertEqual({f.name for f in folder.iterdir()}, {"events.jsonl", "manifest.json"})
            if spec["variant"] == "shuffle":
                fixed = pairs[spec["number"] - 1][1]
                names = {row["id"] for row in fixed["rows"]}
                self.assertTrue(names.isdisjoint(row["id"] for row in spec["rows"]))
                for point in task["cutoffs"]:
                    self.assertEqual(
                        bench.baselines(bench.visible(spec["rows"], point)),
                        bench.baselines(bench.visible(fixed["rows"], point)),
                    )

    def test_vendor_identity_deduplicates_deliveries(self):
        task, spec = bench.stage(self.root, 8, "fixed")
        self.assertEqual(len(spec["rows"]), 3)
        events = bench.visible(spec["rows"], task["cutoffs"][-1])
        self.assertEqual(len(events), 2)
        self.assertIn("cloud-alert-lab/signal-e5d91", events)

    def test_reference_methods_and_visibility(self):
        for number, variant, predictions in [
            (1, "fixed", [(False, False, False), (True, False, True), (True, True, True)]),
            (2, "fixed", [(False, False, False), (True, False, True), (True, False, True)]),
            (3, "fixed", [(False, False, False), (True, False, False), (True, False, False)]),
            (6, "fixed", [(True, True, True), (True, False, True)]),
            (1, "omit_gateway", [(True, False, True)]),
            (1, "omit_deployment", [(True, True, True)]),
        ]:
            task, spec = bench.stage(self.root, number, variant)
            observed = [bench.baselines(bench.visible(spec["rows"], t)) for t in task["cutoffs"]]
            self.assertEqual(observed, predictions)

    def test_incomplete_or_unavailable_citations_fail(self):
        task, spec = bench.stage(self.root, 1, "fixed")
        early, _, late = [bench.visible(spec["rows"], t) for t in task["cutoffs"]]
        refs = [key for key, row in late.items() if row["source"] != "inventory"]
        link = "web_read_linked"
        report = {"claims": {link: refs}, "links": [], "work": []}
        self.assertEqual(bench.citation_checks(late, report, link), (2, 0))
        self.assertEqual(bench.citation_checks(early, report, None), (1, 1))
        refs.pop()
        self.assertEqual(bench.citation_checks(late, report, link), (2, 1))

    def test_object_identity_and_outcomes_matter(self):
        task, spec = bench.stage(self.root, 1, "fixed")
        events = bench.visible(spec["rows"], task["cutoffs"][-1])
        cloud = next(k for k, row in events.items() if row["source"] == "cloudtrail")
        counts = dict(
            observed_attempts=1,
            successful_reads=1,
            denied_attempts=0,
            failed_attempts=0,
            distinct_successful_objects=1,
            unknown_results=0,
        )
        report = {"claims": {"cloud_read": [cloud]}, "counts": counts}
        self.assertTrue(bench.impact(events, report)["match"])
        counts["unknown_results"] = 1
        self.assertFalse(bench.impact(events, report)["match"])
        counts["unknown_results"] = 0
        report["claims"]["cloud_read"] = ["foreign"]
        self.assertFalse(bench.impact(events, report)["match"])
