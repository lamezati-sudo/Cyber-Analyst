"""Package only reviewed sources and keep the ungraded exercise independent."""

import hashlib
import io
import json
import subprocess
import tempfile
import unittest
import zipfile
from pathlib import Path
from unittest.mock import patch

from scripts import package_release as release


class Release(unittest.TestCase):
    def test_boundaries(self):
        for path in (
            ".env",
            "docs/.env.local",
            "private/file",
            "docs/held-out/data",
            "backup.dump",
            "frontend/node_modules/lib",
            "backend/.venv/module",
            "fixtures/captures/example",
            "docs/../outside",
            "/absolute",
            "unreviewed/notes.md",
            "docs/test.key",
        ):
            self.assertFalse(release.allowed(path), path)
        for path in (".env.example", "docs/walkthrough.mp4", "fixtures/public/events.jsonl"):
            self.assertTrue(release.allowed(path))

    def test_reject_dirty_checkout(self):
        with patch.object(release, "git", return_value=b" M README.md"):
            with self.assertRaises(SystemExit):
                release.build()

    @unittest.skipUnless((release.ROOT / ".git").exists(), "Packaging requires Git metadata")
    def test_ship_known_commit(self):
        # Use the committed tree even when a developer has unrelated local edits.
        git = release.git
        with patch.object(
            release, "git", side_effect=lambda *a: b"" if a[0] == "status" else git(*a)
        ):
            commit, files = release.build()
        manifest = json.loads(files["manifest.json"])
        self.assertEqual(manifest["commit"], commit)
        self.assertEqual(len(manifest["archives"]), 3)
        for filename, info in manifest["archives"].items():
            body = files[filename]
            self.assertEqual(hashlib.sha256(body).hexdigest(), info["sha256"])
            self.assertEqual(len(body), info["bytes"])
            with zipfile.ZipFile(io.BytesIO(body)) as archive:
                names = {name.split("/", 1)[1] for name in archive.namelist()}
                self.assertNotIn(".env", names)
                if filename.endswith("-offline.zip"):
                    self.assertFalse(
                        any("expected" in name or "evaluation" in name for name in names)
                    )
                    self.assertIn("docs/releases/offline.md", names)
                    with tempfile.TemporaryDirectory() as tmp:
                        archive.extractall(tmp)
                        root = Path(tmp) / Path(filename).stem
                        for args in (["edge"], ["cloud"], ["trace"], ["trace", "3", "4"]):
                            output = subprocess.check_output(
                                ["node", "benchmarks/web/inspect.js", *args], cwd=root
                            )
                            self.assertEqual(output.count(b"Case 0"), 2)
                else:
                    self.assertIn("scripts/benchmark.py", names)
                    self.assertIn("backend/tests/replay_lab.py", names)
                    self.assertIn("docs/evaluation/results.json", names)
                    self.assertIn("docs/evaluation/handoff.md", names)
                    self.assertEqual(
                        "frontend/src/main.tsx" in names, filename.endswith("-lab.zip")
                    )
