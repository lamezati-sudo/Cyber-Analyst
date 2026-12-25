"""Verify the host grader fails closed, including on a duplicate queue update."""

import contextlib
import io
import json
import unittest
from unittest.mock import patch

from scripts import score


class ScoreTests(unittest.TestCase):
    def test_explicit_mismatch_and_duplicate(self):
        key = json.loads((score.KEYS / "W01.json").read_bytes())
        reports = [
            dict(
                reason=p["reason"],
                next_record=p["next_record"],
                as_of=p["as_of"],
                evidence=[{"source_id": ref} for ref in p["evidence"]],
                claims=dict.fromkeys(p["required"]),
            )
            for p in key["checkpoints"]
        ]
        original = dict(updates=1, cases=[{}])
        row = dict(
            reports=reports,
            before=original,
            after=original,
            same=True,
            duplicate=6,
            count=6,
            issues=False,
        )
        self.assertEqual(score.summarize([key], [row])[1], 0)
        reports[-1]["reason"] = "wrong"
        reports[0]["claims"]["theft_confirmed"] = []
        row["after"] = dict(updates=2, cases=[{}])
        output = io.StringIO()
        with (
            patch.object(score, "run", return_value=[row]),
            patch("sys.argv", ["score.py"]),
            contextlib.redirect_stdout(output),
        ):
            self.assertEqual(score.main(), 1)
        for message in (
            "reason expected",
            "forbidden theft_confirmed",
            "exact replay changed",
            "missing output",
            "10 failed",
        ):
            self.assertIn(message, output.getvalue())

    def test_no_results(self):
        self.assertNotEqual(score.summarize([{}], [])[1], 0)
