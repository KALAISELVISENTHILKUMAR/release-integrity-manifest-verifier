import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class CliTests(unittest.TestCase):
    def fixture(self, data):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        path = Path(tmp.name) / "test.json"
        path.write_text(json.dumps(data), encoding="utf-8")
        return path

    def run_gate(self, path, *args):
        return subprocess.run([sys.executable, "audit.py", str(path), *args],
                              cwd=ROOT, capture_output=True, text=True, timeout=10)

    def assert_findings(self, result, expected):
        self.assertEqual(result.returncode, 1, result.stderr)
        findings = json.loads(result.stdout)["findings"]
        self.assertEqual([row.get("rule", row.get("reason")) for row in findings], expected)

    def assert_pass(self, result):
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), {"findings": []})

    def assert_invalid(self, result):
        self.assertEqual(result.returncode, 2, result.stdout)
        self.assertEqual(result.stdout, "")
        self.assertTrue(result.stderr)

    def invoke(self, path, root=ROOT):
        return self.run_gate(path, "--root", str(root))

    def test_sample_matches(self):
        self.assert_pass(self.invoke("sample.json"))

    def test_tampered_or_missing_file_blocks(self):
        sample = json.loads((ROOT / "sample.json").read_text(encoding="utf-8"))
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            (root / "artifact.txt").write_bytes(b"x" * sample["artifacts"][0]["size_bytes"])
            self.assert_findings(self.invoke(self.fixture(sample), root), ["sha256-mismatch"])
            (root / "artifact.txt").unlink()
            self.assert_findings(self.invoke(self.fixture(sample), root), ["missing-regular-file"])

    def test_parent_traversal_fails_closed(self):
        bad = {"artifacts": [{"path": "../artifact.txt", "sha256": "a" * 64}]}
        self.assert_invalid(self.invoke(self.fixture(bad)))

    def test_symlink_fails_closed(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            fallback = root / "other.txt"
            fallback.write_text("payload", encoding="utf-8")
            try:
                (root / "artifact.txt").symlink_to(fallback)
            except (NotImplementedError, OSError):
                self.skipTest("symlinks unavailable for this account")
            self.assert_invalid(self.invoke("sample.json", root))

    def test_duplicate_artifact_fails_closed(self):
        row = {"path": "artifact.txt", "sha256": "a" * 64}
        self.assert_invalid(self.invoke(self.fixture({"artifacts": [row, row]})))


    def test_wrong_size_blocks(self):
        sample = json.loads((ROOT / "sample.json").read_text(encoding="utf-8"))
        sample["artifacts"][0]["size_bytes"] += 1
        self.assert_findings(self.invoke(self.fixture(sample)), ["size-mismatch"])

    def test_bad_schema_blocks(self):
        sample = json.loads((ROOT / "sample.json").read_text(encoding="utf-8"))
        for invalid in (True, "1", 2):
            with self.subTest(invalid=invalid):
                sample["schema_version"] = invalid
                self.assert_invalid(self.invoke(self.fixture(sample)))

    def test_duplicate_json_fields_block(self):
        with tempfile.TemporaryDirectory() as temp:
            malformed = Path(temp) / "malformed.json"
            malformed.write_text('{"artifacts":[],"artifacts":[]}', encoding="utf-8")
            result = self.invoke(malformed)
            self.assert_invalid(result)
            self.assertIn("duplicate JSON field", result.stderr)
