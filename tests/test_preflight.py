from pathlib import Path
import json
import os
import subprocess
import sys
import tempfile
import unittest
from unittest.mock import patch

import secrets_preflight as sp


class PreflightTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.root = Path(self.tmp.name)

    def tearDown(self):
        self.tmp.cleanup()

    def scan(self, data, label="demo.txt"):
        r = sp.ScanReport()
        sp.scan_bytes(data, label, r)
        return r.result()

    def test_clean(self):
        self.assertEqual(self.scan(b"hello world")["status"], "no-rule-matches")

    def test_credential_assignment(self):
        marker = "synthetic-not-live-credential"
        r = self.scan(("api_key = " + marker).encode())
        self.assertEqual(r["findings"], [{"location": "demo.txt", "line": 1, "rule": "credential-assignment"}])
        self.assertNotIn(marker, json.dumps(r))

    def test_placeholders(self):
        for placeholder in ("", "YOUR_API_KEY", "REPLACE_WITH_KEY", "change-me", "xxxxxxxxxx", "${ENV_KEY}", "<YOUR_TOKEN>", "process.env.KEY", "os.getenv('KEY')", "0000000000"):
            with self.subTest(placeholder=placeholder):
                self.assertEqual(self.scan(("api_key = '" + placeholder + "'").encode())["findings"], [])

    def test_quotes_and_json(self):
        text = ("{\"API_KEY\":\"" + "training-demo-credential" + "\"}").encode()
        self.assertEqual(self.scan(text)["findings"][0]["rule"], "credential-assignment")

    def test_github_shape(self):
        marker = "gh" + "p_" + "Q" * 36
        r = self.scan(("hello\n" + marker).encode())
        self.assertEqual(r["findings"][0]["line"], 2)
        self.assertEqual(r["findings"][0]["rule"], "github-token-shape")
        self.assertNotIn(marker, json.dumps(r))

    def test_aws_shape(self):
        marker = "AK" + "IA" + "Q" * 16
        self.assertEqual(self.scan(marker.encode())["findings"][0]["rule"], "aws-access-id-shape")

    def test_fine_grained_shape(self):
        marker = "github_" + "pat_" + "Q" * 40
        self.assertEqual(self.scan(marker.encode())["findings"][0]["rule"], "github-fine-grained-shape")

    def test_aws_temporary_shape(self):
        marker = "AS" + "IA" + "Q" * 16
        self.assertEqual(self.scan(marker.encode())["findings"][0]["rule"], "aws-access-id-shape")

    def test_generic_shape(self):
        marker = "s" + "k-" + "Q" * 24
        self.assertEqual(self.scan(marker.encode())["findings"][0]["rule"], "generic-secret-token-shape")

    def test_private_key_header(self):
        marker = "-----BEGIN " + "PRIVATE" + " KEY-----"
        self.assertEqual(self.scan(marker.encode())["findings"][0]["rule"], "private-key-header")

    def test_deduplicated_line(self):
        marker = "synthetic-not-live-credential"
        text = f"api_key = {marker}; password = {marker}"
        self.assertEqual(len(self.scan(text.encode())["findings"]), 1)

    def test_short_value_ignored(self):
        self.assertEqual(self.scan(b"password = short")["findings"], [])

    def test_binary_skipped(self):
        r = self.scan(b"\x00\x01")
        self.assertEqual(r["skipped"]["binary"], 1)
        self.assertEqual(r["files_scanned"], 0)

    def test_oversized_incomplete(self):
        r = self.scan(b"x" * (sp.MAX_BYTES + 1))
        self.assertEqual(r["status"], "incomplete")

    def test_tree_order(self):
        for f in ("z.py", "a.py"):
            (self.root / f).write_text("api_key = " + "synthetic-not-live-value")
        r = sp.scan_tree(self.root).result()
        self.assertEqual([f["location"] for f in r["findings"]], ["a.py", "z.py"])

    def test_ignored_dirs(self):
        for dir in (".git", "node_modules"):
            (self.root / dir).mkdir()
            (self.root / dir / "item.txt").write_text("password = " + "synthetic-not-live-value")
        r = sp.scan_tree(self.root).result()
        self.assertEqual(r["skipped"]["directory"], 2)
        self.assertEqual(r["findings"], [])

    def test_symlinks_ignored(self):
        outside = self.root / "real.txt"
        outside.write_text("clean")
        (self.root / "sym.txt").symlink_to(outside)
        r = sp.scan_tree(self.root).result()
        self.assertEqual(r["skipped"]["symlink"], 1)
        self.assertEqual(r["files_scanned"], 1)

    def test_invalid_root(self):
        self.assertEqual(sp.scan_tree(self.root / "missing").result()["status"], "incomplete")

    def test_file_limit(self):
        (self.root / "a.txt").write_text("clean")
        (self.root / "b.txt").write_text("clean")
        with patch("secrets_preflight.MAX_FILES", 1):
            self.assertEqual(sp.scan_tree(self.root).result()["status"], "incomplete")

    def test_finding_limit(self):
        with patch("secrets_preflight.MAX_FINDINGS", 1):
            r = self.scan(("api_key = " + "synthetic-not-live-value\n") .encode() * 3)
            self.assertEqual(r["status"], "incomplete")
            self.assertEqual(len(r["findings"]), 1)

    def test_cli_stdin(self):
        cmd = [sys.executable, str(Path(sp.__file__).resolve()), "stdin", "--label", "demo-revision:sample.env"]
        marker = "synthetic-not-live-value"
        proc = subprocess.run(cmd, input=("password = " + marker).encode(), capture_output=True)
        self.assertEqual(proc.returncode, 1)
        self.assertNotIn(marker.encode(), proc.stdout + proc.stderr)
        self.assertEqual(json.loads(proc.stdout)["findings"][0]["location"], "demo-revision:sample.env")
        self.assertEqual(subprocess.run(cmd, input=b"clean", capture_output=True).returncode, 0)

    def test_cli_tree_and_incomplete(self):
        cmd = [sys.executable, str(Path(sp.__file__).resolve()), "tree", str(self.root)]
        (self.root / "clean.txt").write_text("clean")
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 0)
        (self.root / "large.txt").write_bytes(b"x" * (sp.MAX_BYTES + 1))
        self.assertEqual(subprocess.run(cmd, capture_output=True).returncode, 2)


if __name__ == "__main__":
    unittest.main()
