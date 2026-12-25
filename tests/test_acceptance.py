"""An incomplete or altered matrix must not be published as a passing record."""

import unittest

from scripts.check_acceptance import REPORT, verify


class Acceptance(unittest.TestCase):
    def test_record(self):
        verify(REPORT.read_text(encoding="utf8"))

    def test_drift(self):
        text = REPORT.read_text(encoding="utf8")
        for old, new in (
            ("ING-02", "ING-01"),
            ("SEC-06", "SEC-07"),
            ("Ingest Zeek", "Observe Zeek"),
            ("[82cee9a][candidate]", "[other][candidate]"),
            ("| PASS |", "| OPEN |"),
            ("scripts/check_endpoint.py", "scripts/absent.py"),
            ("`test_schedule`", "`test_missing_schedule`"),
        ):
            with self.subTest(old=old), self.assertRaises(ValueError):
                verify(text.replace(old, new, 1))
