"""Rule boundaries, incomplete evidence and relationships independent of scenario labels."""

import unittest
from dataclasses import replace
from datetime import timedelta

from backend.detection.engine import bursts, evaluate, expected, policy
from backend.identity.sources import instant
from benchmarks.detection.generate import cases


def change(bundle, ref, **fields):
    return replace(
        bundle,
        cloud=[
            replace(e, data=dict(e.data, **fields)) if e.ref == ref else e for e in bundle.cloud
        ],
    )


def signals(bundle, cfg=None):
    return {f["rule"]: f for f in evaluate(bundle, cfg or policy())["findings"]}


class Rules(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        samples = list(cases())
        cls.base = samples[2]
        cls.host = samples[13]
        cls.samples = samples

    def test_all_positive_and_repeated(self):
        b = self.host
        report = evaluate(b, policy())
        self.assertEqual(list(signals(b)), ["R1", "R2", "R3", "R4", "R5"])
        self.assertEqual(
            report, evaluate(replace(b, cloud=b.cloud * 2, hosts=b.hosts * 2), policy())
        )
        self.assertEqual(report["cloud_endpoint"], "unknown")
        self.assertEqual(report["configuration"], policy())
        self.assertEqual(len({f["id"] for f in report["findings"]}), 5)
        link = signals(b)["R4"]["details"]
        self.assertEqual(
            (link["delta_ms"], link["connection"]["sport"], link["process_image"]),
            (400, 51920, "UnlistedViewer.exe"),
        )

    def test_schedule(self):
        cfg = policy()
        cfg["R1"]["windows"] = [dict(start="22:00", end="06:00", days=[6])]
        self.assertEqual(list(signals(self.base, cfg)), ["R2"])
        for hour, ok in (
            ("03T21:59", False),
            ("03T22:00", True),
            ("04T05:59", True),
            ("04T06:00", False),
            ("05T03:00", False),
        ):
            self.assertEqual(expected(instant("2027-01-" + hour + ":00Z"), cfg["R1"]), ok)
        cfg["R1"]["windows"][0]["end"] = "22:00"
        with self.assertRaises(ValueError):
            evaluate(self.base, cfg)

    def test_dst(self):
        cfg = dict(zone="America/New_York", windows=[dict(days=[6], start="01:00", end="03:00")])
        for utc, ok in (
            ("03-14T06:59", True),
            ("03-14T07:00", False),
            ("11-07T05:30", True),
            ("11-07T06:30", True),
        ):
            self.assertEqual(expected(instant("2027-" + utc + ":00Z"), cfg), ok)

    def test_no_unique_credential_or_incomplete_sources(self):
        self.assertEqual(signals(self.samples[8]), {})
        result = evaluate(self.samples[11], policy())
        self.assertEqual(result["account"]["account"], "Ben")
        self.assertIsNone(result["impact"]["requests"])
        self.assertTrue(all(result["gaps"].values()))
        self.assertEqual(result["findings"], [])
        self.assertIsNone(
            evaluate(change(self.samples[11], "T1", failed=True), policy())["account"]["account"]
        )

    def test_threshold(self):
        for n in (19, 20, 21):
            b = replace(
                self.base,
                cloud=[
                    r
                    for r in self.base.cloud
                    if r.data.get("outcome") != "success" or int(r.ref[1:]) <= n
                ],
            )
            results = signals(b)
            self.assertEqual("R2" in results, n >= 20)
            if n >= 20:
                self.assertEqual(results["R2"]["details"]["distinct_keys"], n)
                self.assertEqual(
                    set(results["R2"]["refs"]), {"T1"} | {f"C{i + 1}" for i in range(n)}
                )
        cfg = policy()
        cfg["R2"]["threshold"] = 25
        self.assertNotIn("R2", signals(self.base, cfg))
        self.assertNotIn("R2", signals(self.samples[10]))
        self.assertNotIn("R2", signals(self.samples[17]))

    def test_credential_partition(self):
        first = next(e for e in self.base.cloud if e.ref == "T1")
        second = replace(first, native="different", ref="T2", data=dict(first.data, key="other"))
        b = replace(self.base, cloud=[*self.base.cloud, second])
        for i in range(1, 13):
            b = change(b, "C" + str(i), key="other")
        report = evaluate(b, policy())
        self.assertEqual(len(report["sessions"]), 2)
        self.assertNotIn("R2", signals(b))

    def test_rolling_event_time(self):
        event = next(e for e in self.base.cloud if e.ref == "C1")
        rule = dict(threshold=2, seconds=600)
        later = replace(event, ref="C2", at=event.at + timedelta(seconds=599))
        self.assertFalse(bursts([later, event], rule))
        other = replace(later, data=dict(later.data, bucket="another"))
        self.assertEqual(bursts([other, event], rule), [[event, other]])
        self.assertFalse(
            bursts([event, replace(other, at=event.at + timedelta(seconds=600))], rule)
        )
        self.assertEqual(
            len(bursts([event, other, replace(event, at=event.at + timedelta(seconds=601))], rule)),
            2,
        )

    def test_ticket_is_context_only(self):
        export = self.samples[12]
        finding = signals(export)["R2"]
        self.assertIn("J1", finding["refs"])
        self.assertEqual(evaluate(export, policy())["impact"]["denied"], 4)
        for fields in (
            dict(approved=False),
            dict(role="other"),
            dict(prefix="other/"),
            dict(max_keys=23),
            dict(end="2027-01-04T02:17:00Z"),
            dict(bucket="other"),
        ):
            self.assertEqual(
                signals(change(export, "J1", **fields))["R2"]["details"]["tickets"], []
            )

    def test_range(self):
        partial = self.samples[16]
        result = evaluate(partial, policy())["impact"]
        self.assertEqual(result["distinct_keys"], 24)
        self.assertEqual(result["partial"], [dict(event="C1", receipt="V1", bytes=512, total=2048)])
        for fields in (
            dict(verified=False),
            dict(request="other"),
            dict(last=2047),
            dict(status=200),
        ):
            self.assertFalse(
                evaluate(change(partial, "V1", **fields), policy())["impact"]["partial"]
            )

    def test_parent_missing_and_administration(self):
        rows = self.host.hosts
        altered = replace(self.host, hosts=[h for h in rows if h.data.get("record") != "810"])
        self.assertEqual(list(signals(altered)), ["R1", "R2", "R4"])
        admin = r"D:\Training\ApprovedAdmin.exe"
        hosts = [
            replace(h, data=dict(h.data, image=admin))
            if h.data.get("record") == "810"
            else replace(h, data=dict(h.data, parent_image=admin))
            if h.data.get("record") == "811"
            else h
            for h in rows
        ]
        self.assertEqual(list(signals(replace(self.host, hosts=hosts))), ["R1", "R2", "R4"])

    def test_flow_incomplete_and_conflicting(self):
        rows = self.host.hosts
        for kind in ("conn", "network", "sensor", "dhcp"):
            altered = replace(self.host, hosts=[h for h in rows if h.data["kind"] != kind])
            self.assertEqual(list(signals(altered)), ["R1", "R2", "R3"])
        asset = next(h for h in rows if h.feed == "inventory")
        conflict = replace(asset, ref="other", data=dict(asset.data, endpoint="another"))
        self.assertNotIn("R4", signals(replace(self.host, hosts=[*rows, conflict])))
        public = [
            replace(h, data=dict(h.data, src="203.0.113.11")) if "src" in h.data else h
            for h in rows
        ]
        self.assertNotIn("R4", signals(replace(self.host, hosts=public)))

    def test_group_needs_independent_related_signal(self):
        for field, value in (("seconds", 5), ("unusual_destinations", [])):
            cfg = policy()
            cfg["R5" if field == "seconds" else "R4"][field] = value
            self.assertEqual(list(signals(self.host, cfg)), ["R1", "R2", "R3", "R4"])
        rows = self.host.hosts
        parent = next(h for h in rows if h.data.get("record") == "810")
        shifted = [
            replace(
                h, data=dict(h.data, **{k: parent.data[k] for k in ("process", "pid", "image")})
            )
            if h.data["kind"] == "network"
            else h
            for h in rows
        ]
        self.assertEqual(list(signals(replace(self.host, hosts=shifted))), ["R1", "R2", "R3", "R4"])
