import hashlib
import os
import subprocess
import tempfile
import unittest
from dataclasses import replace
from pathlib import Path
from unittest.mock import patch

from backup_integrity.engine import compare_entries
from backup_integrity.errors import ChangedDuringRead, IntegrityError, InvalidManifest, UnsafePath
from backup_integrity.filesystem import CHUNK_SIZE, atomic_write, read_manifest, scan
from backup_integrity.manifest import encode_manifest

if os.name == "nt":
    from backup_integrity.fs_windows import Node
else:
    from backup_integrity.fs_posix import Node

WORKSPACE = Path(__file__).resolve().parents[1]


class Fixture(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory(prefix=".qa-", dir=WORKSPACE)
        self.addCleanup(self.temp.cleanup)
        self.base = Path(self.temp.name)
        self.root = self.base / "backup"
        self.root.mkdir()

    def put(self, name, data=b"synthetic"):
        path = self.root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(data)
        return path

    def entries(self):
        return scan(self.root)[0]


class ScanTests(Fixture):
    def test_empty_directory(self):
        self.assertEqual(self.entries(), [])

    def test_empty_file(self):
        self.put("empty", b"")
        [file] = self.entries()
        self.assertEqual((file.size, file.sha256), (0, hashlib.sha256(b"").hexdigest()))

    def test_unicode_nested_and_spaces(self):
        payload = b"unicode file"
        self.put("вложенный/目录/имя с пробелами.txt", payload)
        [file] = self.entries()
        self.assertEqual(file.path, "вложенный/目录/имя с пробелами.txt")
        self.assertEqual(file.sha256, hashlib.sha256(payload).hexdigest())

    def test_large_file_streamed_in_chunks(self):
        path = self.root / "large.bin"
        expected = hashlib.sha256()
        block = bytes(range(256)) * (CHUNK_SIZE // 256)
        with path.open("wb") as stream:
            for _ in range(12):
                stream.write(block)
                expected.update(block)
            stream.write(b"tail")
            expected.update(b"tail")
        calls = []
        original = Node.read

        def capture(node, length):
            calls.append(length)
            return original(node, length)

        with patch.object(Node, "read", capture):
            [file] = self.entries()
        self.assertEqual(file.size, 12 * CHUNK_SIZE + 4)
        self.assertEqual(file.sha256, expected.hexdigest())
        self.assertGreater(len(calls), 12)
        self.assertEqual(max(calls), CHUNK_SIZE)

    def test_deterministic_manifest(self):
        self.put("z.txt")
        self.put("a/file.txt")
        self.put("m.txt")
        original = Node.names
        first = encode_manifest(self.entries())
        with patch.object(Node, "names", lambda node: list(reversed(original(node)))):
            second = encode_manifest(self.entries())
        self.assertEqual(first, second)

    def test_content_corruption_same_size(self):
        path = self.put("a", b"123")
        before = self.entries()
        path.write_bytes(b"124")
        result = compare_entries(before, self.entries())
        self.assertEqual(result["counts"]["modified"], 1)
        self.assertEqual(result["modified"][0]["path"], "a")

    def test_removed_file(self):
        path = self.put("a")
        before = self.entries()
        path.unlink()
        self.assertEqual(compare_entries(before, self.entries())["missing"], ["a"])

    def test_added_file(self):
        before = self.entries()
        self.put("a")
        self.assertEqual(compare_entries(before, self.entries())["additional"], ["a"])

    def test_renamed_file(self):
        path = self.put("old")
        before = self.entries()
        path.rename(self.root / "new")
        result = compare_entries(before, self.entries())
        self.assertEqual(result["missing"], ["old"])
        self.assertEqual(result["additional"], ["new"])

    def test_permission_error(self):
        self.put("a")
        with patch.object(Node, "read", side_effect=PermissionError("synthetic access denial")):
            with self.assertRaises(PermissionError):
                self.entries()

    def test_file_changes_during_hash(self):
        path = self.put("a", b"x" * (CHUNK_SIZE + 50))
        original = Node.read
        modified = False

        def mutate(node, length):
            nonlocal modified
            data = original(node, length)
            if not modified:
                modified = True
                before = path.stat()
                os.utime(path, ns=(before.st_atime_ns, before.st_mtime_ns + 2_000_000_000))
            return data

        with patch.object(Node, "read", mutate), self.assertRaises(ChangedDuringRead):
            self.entries()
        self.assertTrue(modified)

    def test_directory_changes_during_scan(self):
        self.put("a")
        original = Node.read
        changed = False

        def mutate(node, length):
            nonlocal changed
            if not changed:
                changed = True
                self.put("extra")
            return original(node, length)

        with patch.object(Node, "read", mutate), self.assertRaises(ChangedDuringRead):
            self.entries()

    def test_short_read_fails(self):
        self.put("a")
        with patch.object(Node, "read", return_value=b""), self.assertRaises(ChangedDuringRead):
            self.entries()

    def test_mount_boundary_rejected_before_hash(self):
        self.put("a")
        original = Node.metadata

        def altered_boundary(node):
            metadata = original(node)
            if not metadata.directory:
                return replace(metadata, mount_id=(metadata.mount_id or 0) + 1)
            return metadata

        with (
            patch.object(Node, "metadata", altered_boundary),
            patch.object(Node, "read", side_effect=AssertionError("Must not read mounted target")),
            self.assertRaises(UnsafePath),
        ):
            self.entries()

    def test_hardlink_rejected(self):
        target = self.base / "outside.txt"
        target.write_bytes(b"outside")
        try:
            os.link(target, self.root / "hardlink")
        except OSError as exc:
            self.skipTest(f"Hard links unavailable: {exc.winerror if os.name == 'nt' else exc.errno}")
        with patch.object(Node, "read", side_effect=AssertionError("Must not read target")):
            with self.assertRaises((IntegrityError, OSError)):
                self.entries()

    def test_file_symlink_rejected(self):
        target = self.base / "outside.txt"
        target.write_bytes(b"outside")
        link = self.root / "link"
        try:
            link.symlink_to(target)
        except OSError as exc:
            self.skipTest(f"File symlink unavailable: {exc.winerror if os.name == 'nt' else exc.errno}")
        with patch.object(Node, "read", side_effect=AssertionError("Must not read target")):
            with self.assertRaises((IntegrityError, OSError)):
                self.entries()

    def test_directory_symlink_rejected(self):
        target = self.base / "outside"
        target.mkdir()
        (target / "secret.txt").write_bytes(b"synthetic")
        (target / "child").mkdir()
        (target / "child" / "secret.txt").write_bytes(b"synthetic")
        link = self.root / "link"
        try:
            link.symlink_to(target, target_is_directory=True)
        except OSError as exc:
            self.skipTest(f"Directory symlink unavailable: {exc.winerror if os.name == 'nt' else exc.errno}")
        with patch.object(Node, "read", side_effect=AssertionError("Must not read target")):
            with self.assertRaises((IntegrityError, OSError)):
                self.entries()
            with self.assertRaises((IntegrityError, OSError)):
                scan(link)
            with self.assertRaises((IntegrityError, OSError)):
                scan(link / "child")

    @unittest.skipUnless(os.name == "nt", "Windows junction test")
    def test_junction_rejected(self):
        target = self.base / "outside"
        target.mkdir()
        (target / "secret.txt").write_bytes(b"synthetic")
        junction = self.root / "junction"
        result = subprocess.run(["cmd.exe", "/d", "/c", "mklink", "/J", str(junction), str(target)],
                                capture_output=True, check=False)
        if result.returncode:
            message = result.stderr.decode("ascii", errors="replace").strip()
            self.skipTest(f"Junction creation failed ({result.returncode}): {message}")
        self.addCleanup(junction.rmdir)
        with patch.object(Node, "read", side_effect=AssertionError("Must not read target")):
            with self.assertRaises((IntegrityError, OSError)):
                self.entries()
            with self.assertRaises((IntegrityError, OSError)):
                scan(junction)

    @unittest.skipUnless(os.name == "nt", "Windows sharing semantics")
    def test_writer_handle_denies_hashing(self):
        path = self.put("a")
        with path.open("r+b"):
            with self.assertRaises(OSError):
                self.entries()

    @unittest.skipUnless(os.name == "nt", "Windows sharing semantics")
    def test_concurrent_writer_blocked_during_hash(self):
        path = self.put("a")
        original = Node.read
        denied = []

        def try_writer(node, length):
            with self.assertRaises(OSError):
                with path.open("r+b"):
                    pass
            denied.append(True)
            return original(node, length)

        with patch.object(Node, "read", try_writer):
            self.assertEqual(len(self.entries()), 1)
        self.assertTrue(denied)

    @unittest.skipUnless(os.name == "nt", "Windows reparse metadata branch")
    def test_windows_reparse_attribute_rejected(self):
        from backup_integrity.fs_windows import BasicInfo

        node = Node(0)  # Only the metadata classification is exercised.
        info = BasicInfo()
        info.attributes = 0x400
        with patch.object(node, "_info", return_value=info), self.assertRaises(UnsafePath):
            node.metadata()

    @unittest.skipUnless(os.name == "nt", "Windows hard-link metadata branch")
    def test_windows_hardlink_metadata_rejected(self):
        from backup_integrity.fs_windows import BasicInfo, FileIdInfo, StandardInfo

        node = Node(0)
        basic, standard, identity = BasicInfo(), StandardInfo(), FileIdInfo()
        standard.links = 2
        with (
            patch.object(node, "_info", side_effect=[basic, standard, identity]),
            patch("backup_integrity.fs_windows._file_type", return_value=1),
            self.assertRaises(UnsafePath),
        ):
            node.metadata()

    @unittest.skipUnless(os.name == "posix", "POSIX-only special file")
    def test_fifo_rejected(self):
        os.mkfifo(self.root / "fifo")
        with self.assertRaises(UnsafePath):
            self.entries()

    @unittest.skipUnless(os.name == "posix", "POSIX concurrent content mutation")
    def test_posix_content_mutation_during_hash(self):
        path = self.put("a", b"x" * (CHUNK_SIZE + 50))
        original = Node.read
        modified = False

        def mutate(node, length):
            nonlocal modified
            data = original(node, length)
            if not modified:
                modified = True
                with path.open("r+b") as writer:
                    writer.seek(CHUNK_SIZE)
                    writer.write(b"y")
            return data

        with patch.object(Node, "read", mutate), self.assertRaises(ChangedDuringRead):
            self.entries()

    @unittest.skipUnless(os.name == "posix", "POSIX-only case-sensitive names")
    def test_actual_case_collision(self):
        self.put("file")
        self.put("FILE")
        if len(list(self.root.iterdir())) < 2:
            self.skipTest("Filesystem is case insensitive")
        with self.assertRaises(UnsafePath):
            self.entries()


class AtomicTests(Fixture):
    def test_atomic_create_and_replace(self):
        path = self.base / "manifest.json"
        atomic_write(path, b"old")
        self.assertEqual(read_manifest(path)[0], b"old")
        atomic_write(path, b"new")
        self.assertEqual(read_manifest(path)[0], b"new")
        self.assertEqual(list(self.base.glob(".backup-integrity-*.tmp")), [])

    def test_interrupted_manifest_write_preserves_old(self):
        self._interrupted_write("manifest.json")

    def test_interrupted_report_write_preserves_old(self):
        self._interrupted_write("report.json")

    def _interrupted_write(self, filename):
        path = self.base / filename
        path.write_bytes(b"old")
        original = Node.write

        def interrupted(node, data):
            original(node, data[:3])
            raise KeyboardInterrupt

        with patch.object(Node, "write", interrupted), self.assertRaises(KeyboardInterrupt):
            atomic_write(path, b"new complete data")
        self.assertEqual(path.read_bytes(), b"old")
        self.assertEqual(list(self.base.glob(".backup-integrity-*.tmp")), [])

    def test_interruption_after_publication_keeps_complete_output(self):
        path = self.base / "manifest.json"
        path.write_bytes(b"old")
        original = Node.publish

        def interrupted(node, *args):
            original(node, *args)
            raise KeyboardInterrupt

        with patch.object(Node, "publish", interrupted), self.assertRaises(KeyboardInterrupt):
            atomic_write(path, b"new complete data")
        self.assertEqual(path.read_bytes(), b"new complete data")
        self.assertEqual(list(self.base.glob(".backup-integrity-*.tmp")), [])

    def test_failed_publication_preserves_old(self):
        path = self.base / "manifest.json"
        path.write_bytes(b"old")
        with patch.object(Node, "publish", side_effect=PermissionError("synthetic")), self.assertRaises(PermissionError):
            atomic_write(path, b"new")
        self.assertEqual(path.read_bytes(), b"old")
        self.assertEqual(list(self.base.glob(".backup-integrity-*.tmp")), [])

    def test_reject_output_inside_root(self):
        _, root_id = scan(self.root)
        with self.assertRaises(UnsafePath):
            atomic_write(self.root / "manifest.json", b"no", forbidden_root=root_id)
        self.assertEqual(list(self.root.iterdir()), [])

    def test_manifest_size_limit(self):
        path = self.base / "manifest.json"
        path.write_bytes(b"0123456789")
        with patch("backup_integrity.filesystem.MAX_MANIFEST_BYTES", 5):
            with self.assertRaises(InvalidManifest):
                read_manifest(path)
