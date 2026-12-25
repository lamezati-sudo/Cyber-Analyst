"""Adversarial controls for the synthetic direct-SAML path."""

import copy
import json
import random
import unittest
from dataclasses import replace
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.identity.handoff import TIMES, history, inputs, render
from backend.identity.replay import assess
from backend.identity.sources import canonical, decode, instant, load, parse
from benchmarks.identity.generate import KEY, build, feeds, issuance, mapping, time, uid
from benchmarks.identity.score import bundles, evaluate

ROOT = Path(__file__).resolve().parents[1]


class Evidence(unittest.TestCase):
    def setUp(self):
        self.catalog, self.events = inputs(ROOT, TIMES[-1])
        self.scope = self.catalog["scope"]
        self.data = feeds()

    def report(self, minute=23):
        return evaluate(minute, self.data)[1]

    def test_all_four_handoffs_are_stable(self):
        reports = history(self.events, self.scope, TIMES[-1])
        for i, cutoff in enumerate(TIMES):
            catalog, events = inputs(ROOT, cutoff)
            self.assertEqual(reports[: i + 1], history(events, catalog["scope"], cutoff))
            self.assertTrue(all(e.received <= instant(cutoff) for e in events))
        self.assertEqual(
            [r["revision"]["change"] for r in reports],
            ["initial", "supported", "withdrawn", "restored"],
        )
        self.assertTrue(all(r["s3"] == reports[0]["s3"] for r in reports))
        self.assertEqual(reports[2]["account_at_issuance"]["mappings"], ["M1", "M2"])
        self.assertEqual(reports[2]["sessions"][0]["binding"]["subject"], "S2")
        self.assertEqual(reports[3]["account_at_issuance"]["superseded"], ["M2"])
        self.assertEqual(reports[3]["account_at_issuance"]["audits"], ["A1"])
        self.assertEqual(reports[1]["account_at_issuance"]["account"], "Ben")
        self.assertNotIn("M2", render(reports[:2]))
        self.assertNotIn("A1", render(reports[:3]))
        self.assertEqual(
            render(reports),
            (ROOT / "docs/evaluation/identity-handoffs.md").read_text(encoding="utf8"),
        )

    def test_identical_inputs_and_different_subject(self):
        results = [evaluate(*bundle) for bundle in bundles()]
        self.assertEqual(results[0], results[1])
        self.assertEqual(results[5][1]["account_at_issuance"]["account"], "Asha")
        self.assertFalse(results[8][1]["sessions"])
        self.assertEqual(len(results[8][1]["unlinked"]["missing_or_invalid_key"]), 28)

    def test_native_outcomes_and_credential_redaction(self):
        catalog, files = build(self.data)
        page = catalog["pages"][0]
        page.pop("confirmedReads")
        rows = parse(page, files["access.json"])
        report = assess(rows, self.scope, instant(TIMES[-1]))
        self.assertEqual(len(report["s3"]["unknown"]), 24)
        self.assertEqual(len(report["s3"]["denied"]), 4)
        self.assertEqual(report["s3"]["requests"], 28)
        self.assertTrue(any(e.data["kind"] == "management" for e in rows))
        marker = "sensitive-test-marker"
        t = self.data["session"][2]["T1"]
        t["responseElements"]["credentials"].update(sessionToken=marker, secretAccessKey=marker)
        t["requestParameters"]["sAMLAssertion"] = marker
        self.data["audit"][2]["D1"]["additionalDetails"] = [marker]
        report = self.report()
        self.assertEqual(report["account_at_issuance"]["status"], "supported")
        output = (
            json.dumps(report)
            + repr(self.events)
            + render(history(self.events, self.scope, TIMES[-1]))
        )
        for secret in (KEY, marker, "sessionToken", "secretAccessKey", "accessKeyId", "192.0.2.64"):
            self.assertNotIn(secret, output)

    def test_no_untrusted_attestation(self):
        self.data["access"][2]["C1"]["errorCode"] = "AccessDenied"
        with self.assertRaises(ValueError):
            self.report()
        with self.assertRaises(ValueError):
            decode(b'{"id":1,"id":2}')
        with TemporaryDirectory() as directory:
            root = Path(directory)
            (root / "access.json").write_bytes(b"{}")
            with self.assertRaises(ValueError):
                load(root, self.catalog, instant(TIMES[0]))
        meta = next(p for p in self.catalog["pages"] if p["source"] == "signins")
        for body in ({"value": [], "@odata.nextLink": "opaque"}, {"value": [{}] * 501}):
            with self.assertRaises(ValueError):
                parse(meta, canonical(body))

    def test_graph_context_never_supplies_history(self):
        del self.data["initial"]
        self.data["audit"][2]["D1"].update(authority="issuer", subject="S2", user=uid("account-2"))
        r = self.report()
        self.assertEqual(r["account_at_issuance"]["status"], "unresolved")
        self.assertEqual(len(r["directory_audits"]), 1)
        self.assertEqual([x["shared_address"] for x in r["signins"]], [True, True])
        for key in ("endpoint", "exact_signin", "operator", "delivery"):
            self.assertEqual(r[key], "unknown")

    def test_namespaces_and_validity(self):
        for field, value in (
            ("tenant", "elsewhere"),
            ("issuer", "different"),
            ("provider", "other"),
            ("subject", "s2"),
            ("validTo", time(12)),
            ("user", "unregistered"),
        ):
            with self.subTest(field=field):
                self.data = feeds()
                self.data["initial"][2]["M1"][field] = value
                self.assertIsNone(self.report()["account_at_issuance"]["account"])
        self.data = feeds()
        self.data["initial"][2]["M1"]["validFrom"] = time(12)
        self.assertEqual(self.report()["account_at_issuance"]["account"], "Ben")
        for kind in ("transient", "unspecified", ""):
            self.data["session"][2]["T1"]["responseElements"]["subjectType"] = kind
            self.assertEqual(self.report()["account_at_issuance"]["status"], "unresolved")

    def test_issuance_failures(self):
        for field, value in (
            ("accessKeyId", None),
            ("accessKeyId", ""),
            ("accessKeyId", " "),
            ("accessKeyId", "AKIA" + "X" * 16),
            ("accessKeyId", KEY.lower()),
            ("expiration", time(13)),
            ("expiration", "missing"),
            ("expiration", None),
        ):
            with self.subTest(field=field, value=value):
                self.data = feeds()
                self.data["session"][2]["T1"]["responseElements"]["credentials"][field] = value
                self.assertFalse(self.report()["sessions"])
        self.data = feeds()
        t = self.data["session"][2]["T1"]
        t["responseElements"]["credentials"]["expiration"] = "Jan 4, 2027, 3:12:00 AM"
        self.assertTrue(self.report()["sessions"])
        t["errorCode"] = "AccessDenied"
        self.assertFalse(self.report()["sessions"])

    def test_unverified_issuance_and_future_evidence(self):
        for field, value in (("userIdentity", {"type": "IAMUser"}), ("readOnly", False)):
            self.data = feeds()
            self.data["session"][2]["T1"][field] = value
            self.assertFalse(self.report()["sessions"])
        self.data = feeds()
        self.data["session"][2]["T1"]["eventTime"] = time(24)
        with self.assertRaises(ValueError):
            self.report()
        early = assess(self.events, self.scope, instant(time(17)))
        self.assertEqual(early["s3"]["requests"], 0)
        self.assertEqual(early["account_at_issuance"]["reason"], "no_objects")

    def test_session_context_must_match_on_every_row(self):
        for path in (
            "accountId",
            "principalId",
            "type",
            "arn",
            "accessKeyId",
            "sessionContext.sessionIssuer.arn",
            "sessionContext.sessionIssuer.accountId",
            "sessionContext.sessionIssuer.principalId",
            "sessionContext.attributes.creationDate",
        ):
            with self.subTest(field=path):
                self.data = feeds()
                item = self.data["access"][2]["C1"]["userIdentity"]
                *parents, field = path.split(".")
                for name in parents:
                    item = item[name]
                item[field] = "invalid"
                r = self.report()
                self.assertIsNone(r["account_at_issuance"]["account"])
                self.assertNotIn("C1", r["sessions"][0]["objects"])
                self.assertEqual(len(r["sessions"][0]["objects"]), 27)
        self.data = feeds()
        self.data["access"][2]["C1"]["recipientAccountId"] = "444455556666"
        self.assertEqual(self.report()["account_at_issuance"]["account"], "Ben")
        self.data["session"][2]["T1"]["recipientAccountId"] = "444455556666"
        self.assertFalse(self.report()["sessions"])

    def test_duplicate_and_conflicting_issuances(self):
        self.data["session"][2]["T2"] = issuance("T2", "S1")
        self.assertFalse(self.report()["sessions"])
        rows = self.events * 2
        random.Random(13).shuffle(rows)
        self.assertEqual(
            history(rows, self.scope, TIMES[-1]), history(self.events, self.scope, TIMES[-1])
        )
        rows.append(replace(rows[0], raw=b"conflict"))
        with self.assertRaises(ValueError):
            history(rows, self.scope, TIMES[-1])

    def test_explicit_resolution_only(self):
        for field, value in (
            ("confirms", "unknown"),
            ("supersedes", "unknown"),
            ("tenant", "other"),
            ("user", uid("account-1")),
            ("validTo", time(12)),
        ):
            self.data = feeds()
            self.data["adjudication"][2]["A1"][field] = value
            self.assertEqual(self.report(35)["account_at_issuance"]["status"], "conflicted")
        self.data = feeds()
        self.data["adjudication"][2]["A2"] = dict(
            mapping("A2", 34, 1), confirms=uid("M2"), supersedes=uid("M1")
        )
        self.assertEqual(self.report(35)["account_at_issuance"]["status"], "conflicted")

    def test_policy_is_bounded_and_independent(self):
        original = self.report()
        self.assertEqual(original["sessions"][0]["trust"]["status"], "allow_in_snapshot")
        self.assertEqual(original["policy_by_request"]["C1"]["status"], "allow_in_snapshot")
        bucket = self.data["permissions"][2]["B1"]
        statements = bucket["policy"]["Statement"]
        statements.append(dict(statements[0], Effect="Deny"))
        self.assertEqual(
            self.report()["policy_by_request"]["C1"]["status"], "explicit_deny_in_snapshot"
        )
        statements[0]["Condition"] = {"IpAddress": {}}
        self.assertEqual(self.report()["policy_by_request"]["C1"]["status"], "unsupported")
        bucket["validTo"] = time(13)
        self.assertEqual(self.report()["policy_by_request"]["C1"]["status"], "missing_history")
        trust = self.data["relationship"][2]["R1"]
        trust["policy"]["Statement"][0]["Condition"] = {"unknown": {}}
        r = self.report()
        self.assertEqual(r["sessions"][0]["trust"]["status"], "unsupported")
        self.assertEqual(r["effective_permissions"], "unknown")
        self.assertEqual(r["s3"], original["s3"])
        self.data["relationship"][2]["R2"] = dict(copy.deepcopy(trust), id=uid("R2"))
        self.assertEqual(self.report()["sessions"][0]["trust"]["status"], "overlapping_history")
