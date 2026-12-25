"""P14 evidence controls. Alter one observation, interval or trust boundary at a time."""

import json
import random
import unittest
from copy import deepcopy
from pathlib import Path

from backend.endpoint.replay import TIMES, combine, investigate, local
from backend.endpoint.sources import parse
from backend.identity.sources import instant
from benchmarks.endpoint.generate import IP, build, feeds, ts, utc

ROOT = Path(__file__).resolve().parents[1]


def records(streams):
    catalog, files = build(streams)
    return [
        parse(raw, meta)
        for meta in catalog["files"]
        for raw in files[meta["file"]].splitlines(keepends=True)
    ]


class Correlation(unittest.TestCase):
    def setUp(self):
        self.streams = feeds()
        self.asset = self.streams[0][-1][0]
        self.cover = self.streams[1][-1][0]
        self.lease = self.streams[2][-1][0]
        self.windows = self.streams[5][-1]
        self.net = self.windows[2]["EventData"]
        self.flow = self.streams[6][-1][1]

    def result(self, stamp="02:23:00"):
        return local(records(self.streams), instant(utc(stamp)))

    def link(self):
        return self.result()["links"][0]

    def test_p14_corroboration(self):
        r = investigate(ROOT, TIMES[1])
        self.assertEqual(r["local"], self.result())
        lead = self.link()
        self.assertEqual(lead["binding"]["owner"], "Asha")
        self.assertEqual(lead["delta_ms"], 400)
        self.assertEqual(len(lead["dns_context"]), 1)
        self.assertEqual(lead["reason"], "same_outbound_flow")
        self.assertEqual(r["local"]["corroborated_flows"], 1)
        self.assertEqual(len(r["local"]["unmatched_connections"]), 1)
        self.assertEqual(r["local"]["independent_alerts"], 0)
        parent, child = r["local"]["processes"]
        self.assertEqual(lead["process"], child["ref"])
        self.assertEqual(child["parent"], parent["ref"])
        self.assertEqual(len(child["files"]), 1)
        self.assertTrue(r["relationship"]["shared_signin_address"])
        self.assertEqual(r["relationship"]["status"], "unresolved")
        self.assertEqual(r["cloud"]["account_at_issuance"]["account"], "Ben")
        self.assertEqual(r["cloud"]["endpoint"], "unknown")
        for secret in ("CommandLine", "sample.lab", "ProcessGuid", "ASIA", "accessKeyId"):
            self.assertNotIn(secret, json.dumps(r))

    def test_cloudtrail_with_same_public_egress(self):
        from unittest.mock import patch

        from backend.identity.sources import parse as parse_cloud
        from benchmarks.identity.generate import build as build_cloud
        from benchmarks.identity.generate import feeds as cloud_feeds

        data = cloud_feeds()
        for page in ("access", "session"):
            for row in data[page][2].values():
                row["sourceIPAddress"] = "192.0.2.64"
        config, files = build_cloud(data)
        cloud = [
            event
            for meta in config["pages"]
            if instant(meta["received"]) <= instant(TIMES[1])
            for event in parse_cloud(meta, files[meta["file"]])
        ]
        expected = investigate(ROOT, TIMES[1])
        with patch("backend.endpoint.replay.inputs", return_value=(config, cloud)):
            result = investigate(ROOT, TIMES[1])
        self.assertEqual(result, expected)
        self.assertEqual(result["relationship"]["endpoint"], "unknown")

    def test_disabled_context_and_other_zone(self):
        from dataclasses import replace

        rows = records(self.streams)
        for kind, fields in (
            ("network", {"enabled": False}),
            ("network", {"endpoint": "other"}),
            ("conn", {"zone": "other"}),
            ("sensor", {"sensor": "other"}),
        ):
            altered = [
                replace(e, data={**e.data, **fields}) if e.data["kind"] == kind else e for e in rows
            ]
            self.assertEqual(local(altered, instant(TIMES[1]))["corroborated_flows"], 0)

    def test_same_egress_has_no_cloud_effect(self):
        baseline = combine(ROOT, [], TIMES[1])
        self.asset["owner"] = "Ben"
        self.net["SourceIp"] = self.flow["id.orig_h"] = self.lease["assigned_addr"] = "192.0.2.64"
        r = combine(ROOT, records(self.streams), TIMES[1])
        self.assertEqual(r["local"]["corroborated_flows"], 0)
        self.assertEqual(r["local"]["links"][0]["binding"]["status"], "public_or_shared_address")
        self.assertEqual(r["cloud"], baseline["cloud"])
        self.assertEqual(r["relationship"], baseline["relationship"])

    def test_no_dhcp_requires_static_inventory(self):
        self.streams[2][-1].clear()
        self.assertEqual(self.link()["reason"], "device_not_verified")
        self.asset["ip"] = IP
        self.assertEqual(self.link()["status"], "corroborated")
        self.asset["end"] = utc("02:11:20")
        self.assertEqual(self.link()["status"], "unresolved")

    def test_reassigned_and_overlapping_leases(self):
        old = deepcopy(self.lease)
        old.update(mac="02:00:00:00:00:20", uids=["other"])
        self.streams[2][-1].append(old)
        self.assertEqual(self.link()["binding"]["status"], "conflicting_lease")
        old["lease_time"] = 60
        self.assertEqual(self.link()["status"], "corroborated")
        self.lease["lease_time"] = 60
        old["lease_time"] = 3600
        self.assertEqual(self.link()["binding"]["status"], "no_binding")
        self.streams[0][-1].append(dict(self.asset, id="second", mac=old["mac"], endpoint="other"))
        self.assertEqual(self.link()["binding"]["endpoint"], "other")
        self.assertEqual(self.link()["status"], "unresolved")

    def test_boundary_between_observations(self):
        self.lease["lease_time"] = 800.25
        self.assertEqual(self.link()["reason"], "binding_changed")
        self.lease["lease_time"] = 800
        self.assertEqual(self.link()["reason"], "device_not_verified")

    def test_shared_and_unknown_owner(self):
        for change in (dict(shared=True), dict(shared=False, owner=None)):
            self.asset.update(change)
            lead = self.link()
            self.assertIsNone(lead["binding"]["owner"])
            self.assertEqual(lead["status"], "corroborated")
        self.streams[0][-1].append(dict(self.asset, id="another", endpoint="other"))
        self.assertEqual(self.link()["binding"]["status"], "ambiguous_device")

    def test_coverage_and_middleboxes(self):
        for value in ("egress", "vpn", "proxy", "unknown"):
            self.cover["placement"] = value
            self.assertEqual(self.link()["reason"], "sensor_path_unverified")
        self.cover["placement"] = "internal"
        self.cover["status"] = "gap"
        self.assertEqual(self.link()["coverage"]["state"], "gap")
        self.cover["status"] = "covered"
        self.cover["end"] = utc("02:11:20.400")
        self.assertEqual(self.link()["status"], "unresolved")
        self.streams[1][-1].clear()
        self.assertEqual(self.link()["coverage"]["state"], "unknown")

    def test_time_zone_and_direction(self):
        for delta in (-2.001, 2.001):
            self.flow["ts"] = ts("02:11:20") + delta
            self.assertEqual(self.link()["reason"], "no_compatible_flow")
        self.flow["ts"] = ts("02:11:22")
        self.assertEqual(self.link()["status"], "corroborated")
        for direction in ("false", False, None):
            self.net["Initiated"] = direction
            self.assertEqual(self.link()["status"], "unresolved")
        self.net["Initiated"] = True
        self.assertEqual(self.result("02:11:59")["corroborated_flows"], 0)

    def test_reversed_or_midstream_direction(self):
        self.flow["history"] = "^ShAD"
        self.assertEqual(self.link()["reason"], "flow_direction_uncertain")
        self.flow["history"] = "Dd"
        self.flow["conn_state"] = "OTH"
        self.assertEqual(self.link()["status"], "unresolved")

    def test_five_tuple_is_required(self):
        for field, value in (
            ("id.orig_h", "10.22.0.16"),
            ("id.resp_h", "198.51.100.8"),
            ("id.orig_p", 1234),
            ("id.resp_p", 444),
            ("proto", "udp"),
        ):
            original = self.flow[field]
            self.flow[field] = value
            self.assertEqual(self.link()["reason"], "no_compatible_flow")
            self.flow[field] = original

    def test_process_and_event_ambiguity(self):
        for field, value in (
            ("ProcessGuid", "{61bfb35e-db93-4678-9215-186c55ee2877}"),
            ("ProcessId", 8),
            ("Image", "other.exe"),
            ("UtcTime", "2027-01-04 02:11:12.000"),
        ):
            original = self.net[field]
            self.net[field] = value
            self.assertEqual(self.link()["reason"], "missing_or_conflicting_process")
            self.net[field] = original
        other = deepcopy(self.windows[2])
        other["System"]["EventRecordID"] = 900
        self.windows.append(other)
        self.assertEqual(self.result()["corroborated_flows"], 0)
        self.windows.pop()
        self.streams[6][-1].append(dict(self.flow, uid="second"))
        self.assertEqual(self.link()["reason"], "ambiguous_flow")

    def test_replay_permutations_and_missing_network(self):
        rows = records(self.streams)
        expected = self.result()
        for seed in (11, 23, 92):
            random.Random(seed).shuffle(rows)
            self.assertEqual(local(rows * 2, instant(TIMES[1])), expected)
        self.windows.pop(2)
        report = self.result()
        self.assertEqual(report["corroborated_flows"], 0)
        self.assertEqual(report["network_evidence"], "unobserved")
        self.assertEqual(len(report["processes"]), 2)
        self.assertEqual(report["observed_connections"], 2)

    def test_dns_is_optional_context_only(self):
        self.streams[4][-1][0]["rcode"] = 3
        self.assertFalse(self.link()["dns_context"])
        self.assertEqual(self.link()["status"], "corroborated")
        self.streams[6][-1].clear()
        self.assertEqual(self.link()["status"], "unresolved")
