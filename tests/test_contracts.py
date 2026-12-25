"""Contract tests for synthetic records, independent policy and evaluation keys."""

import hashlib
import json
from pathlib import Path
import shutil
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest

from benchmarks.web.generate import bundles, event_bytes
from benchmarks.web.validate import ContractError, validate_bundle, validate_suite


ROOT = Path(__file__).resolve().parents[1]
PUBLIC = ROOT / "fixtures" / "public"
EXPECTED = ROOT / "benchmarks" / "web" / "expected"
POLICY = ROOT / "config" / "lab-policy.json"


def write_json(path, data):
    path.write_bytes((json.dumps(data, indent=2) + "\n").encode("utf-8"))


class PublicFixtures(unittest.TestCase):
    def test_public_suite(self):
        validate_suite(PUBLIC, EXPECTED, POLICY)
        self.assertEqual(set(bundles()), {"W01", "W02", "W03", "W04"})
        for case, (manifest, rows) in bundles().items():
            with self.subTest(case=case):
                self.assertEqual(
                    validate_bundle(PUBLIC / manifest["dataset_id"]), (manifest, rows)
                )

    def test_generate_in_fresh_directory(self):
        with TemporaryDirectory() as work:
            output = Path(work) / "generated"
            cmd = [sys.executable, str(ROOT / "benchmarks/web/generate.py"), "--output", str(output)]
            subprocess.run(cmd, check=True, capture_output=True)
            subprocess.run([*cmd, "--check"], check=True, capture_output=True)
            for manifest, _ in bundles().values():
                for name in ("manifest.json", "events.jsonl"):
                    path = Path(manifest["dataset_id"]) / name
                    self.assertEqual((output / path).read_bytes(), (PUBLIC / path).read_bytes())

    def test_only_sdk_id_differs_between_paired_records(self):
        samples = bundles()
        left = samples["W01"][1]
        right = samples["W02"][1]
        for i, rows in enumerate((left, right)):
            by_source = {row["source"]: row for row in rows}
            sdk = by_source["application"]["data"].pop("sdk_request_id")
            service = by_source["cloudtrail"]["data"]["request_id"]
            self.assertEqual(sdk == service, i == 0)
        self.assertEqual(event_bytes(left), event_bytes(right))


class InvalidContracts(unittest.TestCase):
    """Mutate isolated copies. Recompute digests so broken references are tested."""

    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        base = Path(tmp.name)
        self.public = shutil.copytree(PUBLIC, base / "public")
        self.expected = shutil.copytree(EXPECTED, base / "expected")
        self.policy = shutil.copyfile(POLICY, base / POLICY.name)
        self.key_path = self.expected / "W01.json"
        self.key = json.loads(self.key_path.read_bytes())
        self.folder = self.public / self.key["dataset_id"]
        self.manifest = json.loads((self.folder / "manifest.json").read_bytes())
        self.rows = [json.loads(line) for line in (self.folder / "events.jsonl").read_bytes().splitlines()]
        self.by_source = {row["source"]: row for row in self.rows}

    def reject_bundle(self, *, refresh=True):
        raw = event_bytes(self.rows)
        (self.folder / "events.jsonl").write_bytes(raw)
        if refresh:
            self.manifest["files"][0].update(count=len(self.rows), sha256=hashlib.sha256(raw).hexdigest())
        write_json(self.folder / "manifest.json", self.manifest)
        with self.assertRaises(ContractError):
            validate_bundle(self.folder)

    def reject_suite(self):
        write_json(self.key_path, self.key)
        with self.assertRaises(ContractError):
            validate_suite(self.public, self.expected, self.policy)

    def test_wrong_digest(self):
        self.manifest["files"][0]["sha256"] = "0" * 64
        self.reject_bundle(refresh=False)

    def test_wrong_count(self):
        self.manifest["files"][0]["count"] += 1
        self.reject_bundle(refresh=False)

    def test_empty_coverage_interval(self):
        interval = self.manifest["coverage"][0]
        interval["end"] = interval["start"]
        self.reject_bundle()

    def test_reversed_deployment_interval(self):
        self.by_source["deployment"]["data"]["valid_to"] = "2027-01-04T09:39:00Z"
        self.reject_bundle()

    def test_nonexistent_calendar_date(self):
        self.by_source["inventory"]["event_time"] = "2026-02-30T09:51:00Z"
        self.reject_bundle()

    def test_duplicate_record_id(self):
        self.by_source["waf"]["id"] = self.by_source["gateway"]["id"]
        self.reject_bundle()

    def test_empty_service_identifier(self):
        self.by_source["cloudtrail"]["data"]["request_id"] = ""
        self.reject_bundle()

    def test_gateway_has_no_matching_request(self):
        self.by_source["gateway"]["data"]["edge_id"] = "0" * 16
        self.reject_bundle()

    def test_application_has_no_mapping(self):
        self.by_source["application"]["data"]["interaction_id"] = "f" * 16
        self.reject_bundle()

    def test_inventory_references_another_artifact(self):
        self.by_source["inventory"]["data"]["digest"] = "0" * 64
        self.reject_bundle()

    def test_wrong_producer(self):
        self.by_source["gateway"]["producer"] = "app-lab"
        self.reject_bundle()

    def test_event_cannot_designate_trust(self):
        self.by_source["gateway"]["data"]["trusted"] = True
        self.reject_bundle()

    def test_answer_field_in_record(self):
        self.by_source["waf"]["data"]["expected"] = "matched_success"
        self.reject_bundle()

    def test_case_label_in_otherwise_valid_field(self):
        self.by_source["inventory"]["data"]["advisory"] = "W01"
        self.reject_bundle()

    def test_future_citation_even_when_event_already_occurred(self):
        # At 10:07 the gateway event happened, but it was not received until 10:08.
        self.key["checkpoints"][1]["evidence"].append(self.by_source["gateway"]["id"])
        self.reject_suite()

    def test_dangling_citation(self):
        self.key["checkpoints"][2]["evidence"].append("0" * 16)
        self.reject_suite()

    def test_contradictory_requirements(self):
        checkpoint = self.key["checkpoints"][0]
        checkpoint["forbidden"].append(checkpoint["required"][0])
        self.reject_suite()

    def test_invalid_clock_tolerance(self):
        policy = json.loads(self.policy.read_bytes())
        policy["clock_tolerance_seconds"] = 61
        write_json(self.policy, policy)
        self.reject_suite()


if __name__ == "__main__":
    unittest.main()
