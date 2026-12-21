import hashlib
import json
import unittest

from backup_integrity.errors import InvalidManifest
from backup_integrity.manifest import Entry, canonical_json, decode_manifest, encode_manifest

DIGEST = hashlib.sha256(b"").hexdigest()


def document(*files):
    return canonical_json({"schema": "backup-integrity/v1", "algorithm": "sha256", "files": files})


def entry(path="file.txt", size=0, sha256=DIGEST):
    return {"path": path, "size": size, "sha256": sha256}


class ManifestTests(unittest.TestCase):
    def test_roundtrip(self):
        manifest = [Entry("nested/данные 空.txt", 0, DIGEST), Entry("a.txt", 0, DIGEST)]
        encoded = encode_manifest(manifest)
        self.assertEqual(decode_manifest(encoded), sorted(manifest, key=lambda e: e.path))
        self.assertEqual(encode_manifest(list(reversed(manifest))), encoded)
        self.assertTrue(encoded.endswith(b"\n"))
        self.assertEqual(encoded, canonical_json(json.loads(encoded)))

    def test_empty_manifest(self):
        self.assertEqual(decode_manifest(encode_manifest([])), [])

    def test_bad_json(self):
        for data in (b"", b"{", b'{"a":', b"[]", b"null", b"\xff", b"{}{}",
                     b'{"test":NaN}', b"[" * 1100 + b"]" * 1100):
            with self.subTest(data=data[:20]), self.assertRaises(InvalidManifest):
                decode_manifest(data)

    def test_duplicate_json_keys(self):
        duplicate = document(entry()).replace(b'"size":0', b'"size":0,"size":1')
        for data in (duplicate, b'{"schema":"x","schema":"y"}'):
            with self.subTest(data=data), self.assertRaises(InvalidManifest):
                decode_manifest(data)

    def test_invalid_schema(self):
        for value in ({"schema": "backup-integrity/v2", "algorithm": "sha256", "files": []},
                      {"schema": "backup-integrity/v1", "algorithm": "md5", "files": []},
                      {"schema": "backup-integrity/v1", "algorithm": "sha256", "files": {}},
                      {"schema": "backup-integrity/v1", "algorithm": "sha256", "files": [], "extra": 1}):
            with self.subTest(value=value), self.assertRaises(InvalidManifest):
                decode_manifest(canonical_json(value))

    def test_invalid_file_fields(self):
        for value in (entry(size=True), entry(size=-1), entry(size=2**63), entry(size=1.5),
                      entry(path=1), entry(sha256="0" * 63), entry(sha256="g" * 64),
                      entry(sha256=DIGEST.upper()), entry(sha256=None), {"path": "x"}, [],
                      dict(entry(), extra=1)):
            with self.subTest(value=value), self.assertRaises(InvalidManifest):
                decode_manifest(document(value))

    def test_path_traversal_and_absolute(self):
        for name in ("../a", "a/../b", "/a", "a//b", "a/./b", "C:/file",
                     "C:file", "\\server\\share", "a\\..\\b", "a/b/", "", "a\x00b"):
            with self.subTest(name=name), self.assertRaises(InvalidManifest):
                decode_manifest(document(entry(name)))

    def test_windows_unsafe_components(self):
        for name in ("a:stream", "dir/CON.txt", "NUL", "a.", "a ", "LPT¹.txt",
                     "CONOUT$", "x?y", "x|y", "x\ny", "a/" + "x" * 256):
            with self.subTest(name=name), self.assertRaises(InvalidManifest):
                decode_manifest(document(entry(name)))

    def test_surrogate_path(self):
        data = document(entry("x")).replace(b'"path":"x"', b'"path":"\\ud800"')
        with self.assertRaises(InvalidManifest):
            decode_manifest(data)

    def test_duplicate_path(self):
        with self.assertRaises(InvalidManifest):
            decode_manifest(document(entry(), entry()))

    def test_encoder_rejects_invalid_entries(self):
        with self.assertRaises(InvalidManifest):
            encode_manifest([Entry("../outside", 0, DIGEST)])
        with self.assertRaises(InvalidManifest):
            encode_manifest([Entry("a", 0, DIGEST), Entry("A", 0, DIGEST)])

    def test_component_case_collisions(self):
        for names in (("Dir/a", "dir/b"), ("file", "FILE"),
                      ("ı/a", "I/b"), ("Straße", "STRASSE"), ("é", "e\u0301")):
            with self.subTest(names=names), self.assertRaises(InvalidManifest):
                decode_manifest(document(*(entry(name) for name in names)))

    def test_file_directory_conflict(self):
        for names in (("a", "a/b"), ("a/b", "a"), ("A", "a/b")):
            with self.subTest(names=names), self.assertRaises(InvalidManifest):
                decode_manifest(document(*(entry(name) for name in names)))

    def test_trusted_manifest_digest(self):
        data = document(entry())
        digest = hashlib.sha256(data).hexdigest()
        self.assertEqual(decode_manifest(data, digest.upper()), [Entry("file.txt", 0, DIGEST)])

    def test_wrong_trusted_digest(self):
        data = document(entry())
        for digest in ("0" * 64, "x" * 64, "a" * 63, ""):
            with self.subTest(digest=digest), self.assertRaises(InvalidManifest):
                decode_manifest(data, digest)
        with self.assertRaises(InvalidManifest):
            decode_manifest(data + b" ", hashlib.sha256(data).hexdigest())

    def test_unsorted_valid_manifest(self):
        data = document(entry("z"), entry("a"))
        self.assertEqual([e.path for e in decode_manifest(data)], ["a", "z"])
