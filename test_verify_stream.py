import json
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile
import unittest

ROOT = Path(__file__).resolve().parent


class StreamTest(unittest.TestCase):
    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root = Path(temp.name)
        self.artifacts = self.root / "assets"
        self.manifests = self.root / "manifests"
        self.artifacts.mkdir()
        self.manifests.mkdir()
        shutil.copyfile(ROOT / "sample.json", self.manifests / "current.json")
        shutil.copyfile(ROOT / "artifact.txt", self.artifacts / "artifact.txt")
        self.cmd = [sys.executable, str(ROOT / "verify_stream.py"),
                    "--manifest-root", str(self.manifests),
                    "--artifact-root", str(self.artifacts)]

    def batch(self, *records):
        text = "".join((r if isinstance(r, str) else json.dumps(r)) + "\n" for r in records)
        p = subprocess.run(self.cmd, input=text, capture_output=True, text=True, timeout=10)
        return p.returncode, [json.loads(line) for line in p.stdout.splitlines()]

    def test_matching_artifact_returns_actual_digest_and_length(self):
        code, rows = self.batch({"request_id": "ok", "manifest": "current.json"})
        self.assertEqual(code, 0)
        result = rows[0]
        self.assertEqual(result["decision"], "pass")
        check = result["checks"][0]
        self.assertEqual(check["expected_sha256"], check["observed_sha256"])
        self.assertEqual(check["bytes"], (self.artifacts / "artifact.txt").stat().st_size)

    def test_mutation_and_manifest_replacement_in_one_running_process(self):
        p = subprocess.run([sys.executable, str(ROOT / "stream_demo.py")], check=True,
                           capture_output=True, text=True, timeout=10)
        a, b, c, d = map(json.loads, p.stdout.splitlines())
        self.assertEqual([row["decision"] for row in (a,b,c,d)], ["pass","block","block","pass"])
        self.assertEqual(a["manifest_sha256"], b["manifest_sha256"])
        self.assertNotEqual(a["checks"][0]["observed_sha256"], b["checks"][0]["observed_sha256"])
        self.assertIn("missing-regular-file", [entry["status"] for entry in c["checks"]])
        self.assertNotEqual(c["manifest_sha256"], d["manifest_sha256"])

    def test_strict_manifest_keys_and_no_duplicate_artifacts(self):
        data = json.loads((ROOT / "sample.json").read_text())
        data["artifacts"].append(dict(data["artifacts"][0]))
        (self.manifests / "duplicate.json").write_text(json.dumps(data), encoding="utf-8")
        (self.manifests / "duplicate-key.json").write_text('{"artifacts":[],"artifacts":[]}', encoding="utf-8")
        code, rows = self.batch({"request_id":"dup", "manifest":"duplicate.json"},
                                {"request_id":"dup-key", "manifest":"duplicate-key.json"},
                                {"request_id":"ok", "manifest":"current.json"})
        self.assertEqual(code, 2)
        self.assertEqual([r["decision"] for r in rows], ["invalid","invalid","pass"])

    def test_escape_and_symlink_rejected_for_manifests_or_artifacts(self):
        try:
            (self.manifests / "link.json").symlink_to(self.manifests / "current.json")
            (self.artifacts / "artifact.txt").unlink()
            (self.artifacts / "artifact.txt").symlink_to(ROOT / "artifact.txt")
        except (OSError, NotImplementedError):
            self.skipTest("symlink creation unavailable")
        code, rows = self.batch({"request_id":"escape", "manifest":"../current.json"},
                                {"request_id":"manifest-link", "manifest":"link.json"},
                                {"request_id":"artifact-link", "manifest":"current.json"})
        self.assertEqual(code, 2)
        self.assertEqual([r["decision"] for r in rows], ["invalid","invalid","invalid"])
        self.assertTrue(all("symlink" in r["error"] for r in rows[1:]))

    def test_request_bounds_and_empty_session_fail_closed(self):
        code, rows = self.batch("Q"*9000, {"request_id":"ok", "manifest":"current.json"},
                                {"request_id":"ok", "manifest":"current.json"})
        self.assertEqual(code, 2)
        self.assertEqual([r["decision"] for r in rows], ["invalid","pass","invalid"])
        empty_code, empty_rows = self.batch()
        self.assertEqual(empty_code, 2)
        self.assertEqual(empty_rows[0]["decision"], "invalid")


if __name__ == "__main__":
    unittest.main()
