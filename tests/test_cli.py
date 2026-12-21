import hashlib
import io
import json
import os
import subprocess
import sys
from unittest.mock import patch

from backup_integrity.manifest import canonical_json
from backup_integrity.cli import main
from backup_integrity.filesystem import atomic_write
from tests.test_filesystem import Fixture, WORKSPACE


class CliTests(Fixture):
    def setUp(self):
        super().setUp()
        self.manifest = self.base / "manifest.json"
        self.report = self.base / "report.json"

    def run_cli(self, code, *arguments):
        process = subprocess.run([sys.executable, "-B", "-m", "backup_integrity", *map(str, arguments)],
                                 cwd=WORKSPACE, capture_output=True, timeout=30)
        self.assertEqual(process.returncode, code, process.stderr.decode("utf-8", errors="replace"))
        if code == 2:
            return None
        report = json.loads(process.stdout)
        log = json.loads(process.stderr)
        self.assertEqual(report["exit_code"], code)
        self.assertEqual(log["exit_code"], code)
        self.assertEqual(log["event"], "command_completed")
        self.assertEqual(log["command"], report["command"])
        self.assertEqual(log["status"], report["status"])
        self.assertEqual(set(log), {"event", "command", "status", "exit_code"})
        self.assertEqual(process.stdout, canonical_json(report))
        return report

    def create(self):
        return self.run_cli(0, "create", self.root, self.manifest)

    def test_create_and_verify_report(self):
        self.put("nested/имя с пробелами.txt", b"private synthetic content")
        created = self.run_cli(0, "create", self.root, self.manifest, "--report", self.report)
        self.assertEqual(json.loads(self.report.read_bytes()), created)
        verified = self.run_cli(0, "verify", self.root, self.manifest, "--report", self.report)
        self.assertEqual(json.loads(self.report.read_bytes()), verified)
        self.assertEqual(verified["differences"]["counts"]["unchanged"], 1)
        self.assertNotIn(b"private synthetic content", self.report.read_bytes())
        self.assertEqual(created["manifest"]["sha256"], hashlib.sha256(self.manifest.read_bytes()).hexdigest())

    def test_verify_differences(self):
        self.put("removed")
        path = self.put("modified", b"a")
        self.create()
        (self.root / "removed").unlink()
        path.write_bytes(b"b")
        self.put("additional")
        result = self.run_cli(1, "verify", self.root, self.manifest, "--report", self.report)
        self.assertEqual(result["differences"]["counts"], {
            "additional": 1, "missing": 1, "modified": 1, "unchanged": 0
        })
        self.assertEqual(json.loads(self.report.read_bytes()), result)

    def test_compare_equal_and_different(self):
        self.put("a", b"a")
        self.create()
        second = self.base / "second.json"
        self.run_cli(0, "create", self.root, second)
        self.assertEqual(self.manifest.read_bytes(), second.read_bytes())
        self.run_cli(0, "compare", self.manifest, second)
        self.put("a", b"b")
        self.run_cli(0, "create", self.root, second)
        result = self.run_cli(1, "compare", self.manifest, second, "--report", self.report)
        self.assertEqual(result["differences"]["modified"][0]["path"], "a")

    def test_summary_and_trusted_hash(self):
        self.put("a", b"12345")
        self.create()
        digest = hashlib.sha256(self.manifest.read_bytes()).hexdigest()
        result = self.run_cli(0, "summary", self.manifest, "--expected-sha256", digest)
        self.assertEqual(result["manifest"]["files"], 1)
        self.assertEqual(result["manifest"]["bytes"], 5)
        self.assertTrue(result["manifest"]["trusted_sha256_verified"])
        result = self.run_cli(0, "verify", self.root, self.manifest, "--expected-sha256", digest)
        self.assertTrue(result["manifest"]["trusted_sha256_verified"])
        result = self.run_cli(0, "compare", self.manifest, self.manifest,
                              "--expected-left-sha256", digest, "--expected-right-sha256", digest)
        self.assertTrue(result["left"]["trusted_sha256_verified"])
        self.assertTrue(result["right"]["trusted_sha256_verified"])

    def test_mismatched_trusted_hash(self):
        self.create()
        result = self.run_cli(3, "verify", self.root, self.manifest, "--expected-sha256", "0" * 64)
        self.assertEqual(result["error"]["kind"], "invalid_manifest")
        self.run_cli(3, "summary", self.manifest, "--expected-sha256", "invalid")
        self.run_cli(3, "compare", self.manifest, self.manifest, "--expected-right-sha256", "0" * 64)

    def test_corrupt_manifest_report(self):
        self.manifest.write_bytes(b'{"schema":')
        result = self.run_cli(3, "verify", self.root, self.manifest, "--report", self.report)
        self.assertEqual(result["error"]["kind"], "invalid_manifest")
        self.assertEqual(json.loads(self.report.read_bytes()), result)

    def test_manifest_path_traversal_fails_before_scan(self):
        self.manifest.write_bytes(canonical_json({
            "schema": "backup-integrity/v1", "algorithm": "sha256",
            "files": [{"path": "../synthetic.txt", "size": 0, "sha256": "0" * 64}],
        }))
        result = self.run_cli(3, "verify", self.root, self.manifest)
        self.assertEqual(result["error"]["kind"], "invalid_manifest")

    def test_missing_manifest_and_root(self):
        self.run_cli(4, "verify", self.root, self.manifest)
        self.run_cli(4, "create", self.base / "missing", self.manifest)
        self.assertFalse(self.manifest.exists())

    def test_output_conflict(self):
        self.run_cli(4, "create", self.root, self.manifest, "--report", self.manifest)
        self.assertFalse(self.manifest.exists())
        self.create()
        before = self.manifest.read_bytes()
        self.run_cli(4, "verify", self.root, self.manifest, "--report", self.manifest)
        self.assertEqual(self.manifest.read_bytes(), before)

    def test_case_alias_output_conflict(self):
        self.create()
        before = self.manifest.read_bytes()
        self.run_cli(4, "verify", self.root, self.manifest, "--report", self.base / "MANIFEST.JSON")
        self.assertEqual(self.manifest.read_bytes(), before)

    def test_report_publication_failure(self):
        missing_parent = self.base / "missing" / "report.json"
        self.run_cli(4, "create", self.root, self.manifest, "--report", missing_parent)
        self.assertFalse(self.manifest.exists())

    def test_report_failure_after_manifest_publication(self):
        stdout, stderr = io.BytesIO(), io.BytesIO()

        def publish(path, data, **kwargs):
            if path == str(self.report):
                raise PermissionError("synthetic report publication denial")
            atomic_write(path, data, **kwargs)

        with (
            patch("backup_integrity.cli.atomic_write", publish),
            patch("backup_integrity.cli.sys.stdout", io.TextIOWrapper(stdout, encoding="utf-8")),
            patch("backup_integrity.cli.sys.stderr", io.TextIOWrapper(stderr, encoding="utf-8")),
        ):
            code = main(["create", str(self.root), str(self.manifest), "--report", str(self.report)])
            self.assertEqual(code, 4)
            self.assertEqual(json.loads(stdout.getvalue())["error"]["kind"], "report_write_failed")
        self.assertEqual(json.loads(self.manifest.read_bytes())["files"], [])
        self.assertFalse(self.report.exists())

    def test_interrupt_exit_code(self):
        stdout, stderr = io.BytesIO(), io.BytesIO()
        # A controlled interrupt at the normal command dispatch boundary.
        with (
            patch("backup_integrity.cli.root_identity", side_effect=KeyboardInterrupt),
            patch("backup_integrity.cli.sys.stdout", io.TextIOWrapper(stdout, encoding="utf-8")),
            patch("backup_integrity.cli.sys.stderr", io.TextIOWrapper(stderr, encoding="utf-8")),
        ):
            code = main(["create", str(self.root), str(self.manifest)])
            self.assertEqual(code, 130)
            self.assertEqual(json.loads(stdout.getvalue())["exit_code"], 130)
            self.assertEqual(json.loads(stderr.getvalue())["exit_code"], 130)
        self.assertFalse(self.manifest.exists())

    def test_output_under_root_rejected(self):
        invalid = self.root / "out.json"
        self.run_cli(4, "create", self.root, invalid)
        self.run_cli(4, "create", self.root, self.manifest, "--report", invalid)
        self.assertFalse(invalid.exists())
        self.assertFalse(self.manifest.exists())

    def test_invalid_cli_usage(self):
        self.run_cli(2, "create")
        self.run_cli(2, "unknown")

    def test_actual_access_denial_windows(self):
        if os.name != "nt":
            self.skipTest("Windows sharing semantics")
        path = self.put("locked")
        with path.open("r+b"):
            result = self.run_cli(4, "create", self.root, self.manifest)
        self.assertEqual(result["status"], "error")
        self.assertFalse(self.manifest.exists())
