"""Export boundaries, progress and replay controls."""

import unittest
from pathlib import Path
from tempfile import TemporaryDirectory

from backend.endpoint.sources import Cursor, distinct, load, parse, read_batch
from backend.identity.sources import canonical, digest, instant
from benchmarks.endpoint.generate import ENDPOINT, GUID, PARENT, build, feeds, utc


class Sources(unittest.TestCase):
    def setUp(self):
        tmp = TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root = Path(tmp.name)
        self.streams = feeds()
        self.catalog, self.files = build(self.streams)
        for name, raw in self.files.items():
            (self.root / name).write_bytes(raw)

    def page(self, name):
        return next(p for p in self.catalog["files"] if p["generation"] == name)

    def test_resume_append_and_partial_tail(self):
        page = self.page("conn")
        path = self.root / page["file"]
        original = path.read_bytes()
        first = read_batch(self.root, page, limit=1)
        self.assertFalse(first.complete)
        self.assertEqual(first.cursor.lines, 1)
        last = read_batch(self.root, page, first.cursor)
        self.assertTrue(last.complete)
        self.assertEqual(last.cursor.lines, 2)
        self.assertEqual(read_batch(self.root, page, last.cursor).rows, [])
        path.write_bytes(original[:-1])
        page["sha256"] = digest(original[:-1])
        partial = read_batch(self.root, page, first.cursor)
        self.assertFalse(partial.complete)
        self.assertEqual(partial.cursor, first.cursor)
        path.write_bytes(original)
        page["sha256"] = digest(original)
        self.assertEqual(read_batch(self.root, page, partial.cursor), last)

    def test_rotate_truncate_and_replacement(self):
        page = self.page("conn")
        batch = read_batch(self.root, page)
        rotated = read_batch(self.root, self.page("conn-previous"))
        self.assertNotEqual(batch.stream, rotated.stream)
        with self.assertRaises(ValueError):
            read_batch(self.root, page, rotated.cursor)
        self.assertEqual(len(distinct(batch.rows + rotated.rows)), 2)
        renamed = dict(page, file="renamed.jsonl")
        (self.root / renamed["file"]).write_bytes(self.files["conn.jsonl"])
        self.assertEqual(read_batch(self.root, renamed, batch.cursor).rows, [])
        for raw in (b"", self.files["conn.jsonl"].replace(b"51920", b"51921")):
            (self.root / page["file"]).write_bytes(raw)
            with self.assertRaises(ValueError):
                read_batch(self.root, dict(page, sha256=digest(raw)), batch.cursor)
        with self.assertRaises(ValueError):
            read_batch(self.root, dict(page, file="../outside.jsonl"))
        with self.assertRaises(ValueError):
            read_batch(self.root, page, Cursor(1, 1, "bad"))

    def test_conflict_and_corrupt_line(self):
        row = self.streams[-1][-1][-1]
        meta = self.page("conn")
        event = parse(canonical(row), meta)
        with self.assertRaises(ValueError):
            distinct([event, parse(canonical(dict(row, history="new")), meta)])
        for line in (b'{"uid":1,"uid":2}', b" " * 65537, b"NaN", b"garbage"):
            with self.assertRaises(ValueError):
                parse(line, meta)
        with self.assertRaises(ValueError):
            read_batch(self.root, dict(meta, sha256="0" * 64))
        for value in (0, True, "0", "65536", None):
            with self.assertRaises(ValueError):
                parse(canonical({**row, "id.orig_p": value}), meta)

    def test_scope_multiplicity_and_availability(self):
        rows = load(Path(__file__).resolve().parents[1], instant(utc("02:23:00")))
        self.assertEqual(len(rows), 10)
        self.assertEqual(len([r for r in rows if r.feed == "conn"]), 2)
        dns = next(r.data for r in rows if r.feed == "dns")
        self.assertTrue(dns["answered"])
        early = load(Path(__file__).resolve().parents[1], instant(utc("02:11:59")))
        self.assertEqual(len(early), 9)
        same = self.streams[-1][-1][-1]
        for key in ("source", "zone"):
            self.assertNotEqual(
                parse(canonical(same), self.page("conn")).ref,
                parse(canonical(same), {**self.page("conn"), key: "another"}).ref,
            )

    def test_sysmon_context_and_restricted_originals(self):
        page = self.page("windows")
        parent, child, network, file = read_batch(self.root, page).rows
        self.assertEqual(
            [x.data["kind"] for x in (parent, child, network, file)],
            ["process", "process", "network", "file"],
        )
        self.assertEqual(child.data["parent"], PARENT.strip("{}"))
        self.assertEqual(child.data["parent"], parent.data["process"])
        self.assertEqual(child.data["process"], GUID.strip("{}"))
        self.assertEqual(file.data["process"], network.data["process"])
        self.assertEqual(child.data["endpoint"], ENDPOINT)
        self.assertIn(b"CommandLine", child.raw)
        self.assertNotIn("CommandLine", repr(child))
        self.assertNotIn("CommandLine", child.data)
        self.assertTrue(network.data["enabled"])
        self.assertFalse(parse(network.raw, dict(page, network_enabled=False)).data["enabled"])
        with self.assertRaises(ValueError):
            parse(network.raw, dict(page, computer="another.lab.invalid"))
        for old, new in (
            (b"Microsoft-Windows-Sysmon", b"Other"),
            (GUID.encode(), b"bad"),
            (b'"EventID":3', b'"EventID":6'),
        ):
            with self.assertRaises(ValueError):
                parse(network.raw.replace(old, new), page)

    def test_dhcp_missing_and_incomplete(self):
        row = self.streams[2][-1][0]
        for patch in ({"msg_types": ["REQUEST"]}, {"msg_types": ["NAK"]}):
            self.assertFalse(
                parse(canonical(dict(row, **patch)), self.page("leases")).data["confirmed"]
            )
        with self.assertRaises(ValueError):
            parse(canonical(dict(row, lease_time=-1)), self.page("leases"))
