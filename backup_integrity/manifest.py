"""Canonical JSON serialization and strict manifest validation."""

import hashlib
import hmac
import json
import re
from dataclasses import dataclass

from .errors import ErrorKind, IntegrityError, InvalidManifest, Stage, UnsafePath
from .fs_types import MAX_FILE_SIZE, RC1_LIMITS
from .paths import PathIndex, collision_key, split_path

SCHEMA = "backup-integrity/v1"
MAX_MANIFEST_BYTES = RC1_LIMITS.max_manifest_bytes
_SHA256 = re.compile(r"[0-9a-f]{64}")
_TRUSTED_SHA256 = re.compile(r"[0-9A-Fa-f]{64}")


@dataclass(frozen=True)
class Entry:
    path: str
    size: int
    sha256: str


def canonical_json(value: object) -> bytes:
    return (json.dumps(value, ensure_ascii=False, sort_keys=True,
                       separators=(",", ":"), allow_nan=False) + "\n").encode("utf-8")


def normalize_trusted_digest(value: str) -> str:
    """Validate an expected SHA-256 without accessing an input document."""
    if type(value) is not str or not _TRUSTED_SHA256.fullmatch(value):
        raise InvalidManifest(kind=ErrorKind.TRUSTED_DIGEST_INVALID, stage=Stage.MANIFEST_TRUST)
    return value.lower()


def is_canonical_digest(value: object) -> bool:
    return type(value) is str and _SHA256.fullmatch(value) is not None


def check_trusted_digest(data: bytes, expected_sha256: str) -> None:
    """Small in-memory compatibility helper; raw data is never reserialized."""
    expected = normalize_trusted_digest(expected_sha256)
    if not hmac.compare_digest(hashlib.sha256(data).hexdigest(), expected):
        raise InvalidManifest(kind=ErrorKind.TRUSTED_DIGEST_MISMATCH, stage=Stage.MANIFEST_TRUST)


def portable_path_key(path: str) -> bytes:
    """Single validated path's future RowIndex key; no directory traversal."""
    tokens = []
    for component in split_path(path):
        token = collision_key(component).encode("utf-8")
        if not token or b"\x00" in token:
            raise UnsafePath("Invalid normalized path component")
        tokens.append(token + b"\x00")
    key = b"".join(tokens)
    if len(key) > RC1_LIMITS.max_key_bytes:
        raise IntegrityError(kind=ErrorKind.RESOURCE_LIMIT, stage=Stage.INDEX)
    return key


def encode_manifest(entries: list[Entry]) -> bytes:
    paths = PathIndex()
    files = []
    for entry in entries:
        _validate_entry(entry.path, entry.size, entry.sha256, paths)
        files.append({"path": entry.path, "size": entry.size, "sha256": entry.sha256})
    data = canonical_json({
        "schema": SCHEMA,
        "algorithm": "sha256",
        "files": sorted(files, key=lambda item: item["path"]),
    })
    if len(data) > MAX_MANIFEST_BYTES:
        raise InvalidManifest("Manifest exceeds the supported size limit")
    return data


def _unique_object(pairs: list[tuple[str, object]]) -> dict:
    result = {}
    for key, value in pairs:
        if key in result:
            raise InvalidManifest("Duplicate JSON object key")
        result[key] = value
    return result


def _reject_constant(_value: str) -> None:
    raise InvalidManifest("Non-standard JSON numeric constant")


def _validate_entry(path: str, size: int, digest: str, paths: PathIndex) -> None:
    if type(path) is not str or type(size) is not int or not 0 <= size <= MAX_FILE_SIZE:
        raise InvalidManifest("Invalid path or size")
    if type(digest) is not str or not _SHA256.fullmatch(digest):
        raise InvalidManifest("Invalid file SHA-256")
    try:
        paths.add(path)
    except UnsafePath as exc:
        raise InvalidManifest(str(exc)) from exc


def decode_manifest(data: bytes, expected_sha256: str | None = None) -> list[Entry]:
    if len(data) > MAX_MANIFEST_BYTES:
        raise InvalidManifest("Manifest exceeds the supported size limit")
    if expected_sha256 is not None:
        check_trusted_digest(data, expected_sha256)
    try:
        root = json.loads(data.decode("utf-8"), object_pairs_hook=_unique_object,
                          parse_constant=_reject_constant)
    except (UnicodeError, ValueError, RecursionError) as exc:
        raise InvalidManifest("Malformed manifest JSON") from exc

    if type(root) is not dict or set(root) != {"schema", "algorithm", "files"}:
        raise InvalidManifest("Invalid manifest object")
    if root["schema"] != SCHEMA or root["algorithm"] != "sha256" or type(root["files"]) is not list:
        raise InvalidManifest("Unsupported manifest schema or algorithm")
    entries = []
    paths = PathIndex()
    for item in root["files"]:
        if type(item) is not dict or set(item) != {"path", "size", "sha256"}:
            raise InvalidManifest("Invalid file entry")
        path, size, digest = item["path"], item["size"], item["sha256"]
        _validate_entry(path, size, digest, paths)
        entries.append(Entry(path, size, digest))
    return sorted(entries, key=lambda entry: entry.path)
