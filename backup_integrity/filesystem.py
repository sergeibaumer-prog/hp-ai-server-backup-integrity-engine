"""Safe filesystem operations and atomic artifact publication."""

import hashlib
import os
import uuid
from contextlib import ExitStack, contextmanager
from pathlib import Path

from .errors import ChangedDuringRead, InvalidManifest, UnsafePath
from .manifest import MAX_MANIFEST_BYTES, Entry
from .paths import PathIndex, collision_key, validate_component

if os.name == "nt":
    from .fs_windows import open_anchor
else:
    from .fs_posix import open_anchor

CHUNK_SIZE = 1024 * 1024


def _absolute(path: str | os.PathLike) -> Path:
    absolute = Path(os.path.abspath(path))
    if os.name == "nt" and (
        len(absolute.drive) != 2 or absolute.drive[1] != ":"
        or not absolute.drive[0].isascii() or not absolute.drive[0].isalpha()
    ):
        raise UnsafePath("Only local Windows drive paths are supported")
    for part in absolute.parts[1:]:
        validate_component(part)
    return absolute


@contextmanager
def open_directory(path: str | os.PathLike, *, writable: bool = False):
    absolute = _absolute(path)
    if absolute == Path(absolute.anchor):
        raise UnsafePath("Filesystem root is unsupported")
    with ExitStack() as stack:
        node = stack.enter_context(open_anchor(absolute.anchor))
        chain = [node.metadata().identity]
        bindings = []
        for index, name in enumerate(absolute.parts[1:]):
            parent = node
            final = index == len(absolute.parts) - 2
            node = stack.enter_context(parent.child(
                name, directory=True, traverse=not final, writable=writable and final))
            metadata = node.metadata()
            chain.append(metadata.identity)
            bindings.append((parent, name, metadata.identity, metadata.mount_id))
        yield node, tuple(chain)
        # Confirm that every opened directory is still bound to its original name.
        for parent, name, identity, mount_id in bindings:
            with parent.child(name, directory=True, traverse=True) as current:
                metadata = current.metadata()
                if (metadata.identity, metadata.mount_id) != (identity, mount_id):
                    raise ChangedDuringRead("Directory binding changed")


def _artifact_path(path: str | os.PathLike) -> tuple[Path, str]:
    absolute = _absolute(path)
    if not absolute.name:
        raise UnsafePath("Artifact must be a file")
    return absolute.parent, absolute.name


def _require_same(parent, name: str, original) -> None:
    with parent.child(name, directory=original.directory) as current:
        if current.metadata() != original:
            raise ChangedDuringRead("Filesystem object changed during processing")


def _read_stable(node, limit: int | None = None) -> tuple[int, str, bytes | None]:
    before = node.metadata()
    if before.directory:
        raise UnsafePath("Regular file required")
    if limit is not None and before.size > limit:
        raise InvalidManifest("Manifest exceeds the supported size limit")
    digest = hashlib.sha256()
    total = 0
    content = bytearray() if limit is not None else None
    while True:
        chunk = node.read(CHUNK_SIZE)
        if not chunk:
            break
        total += len(chunk)
        if total > before.size or (limit is not None and total > limit):
            raise ChangedDuringRead("File grew during read")
        digest.update(chunk)
        if content is not None:
            content.extend(chunk)
    if node.metadata() != before or total != before.size:
        raise ChangedDuringRead("File changed during read")
    return total, digest.hexdigest(), bytes(content) if content is not None else None


def scan(root: str | os.PathLike) -> tuple[list[Entry], tuple[int, int]]:
    entries = []
    paths = PathIndex()

    def walk(directory, prefix: str, root_boundary: tuple[int, int | None]) -> None:
        before = directory.metadata()
        names = sorted(directory.names())
        for name in names:
            validate_component(name)
            relative = f"{prefix}/{name}" if prefix else name
            with directory.child(name) as child:
                metadata = child.metadata()
                if metadata.boundary != root_boundary:
                    raise UnsafePath("Filesystem boundary crossed")
                paths.add(relative, is_file=not metadata.directory)
                if metadata.directory:
                    walk(child, relative, root_boundary)
                else:
                    size, digest, _ = _read_stable(child)
                    entries.append(Entry(relative, size, digest))
                _require_same(directory, name, metadata)
        if sorted(directory.names()) != names or directory.metadata() != before:
            raise ChangedDuringRead("Directory changed during enumeration")

    with open_directory(root) as (directory, chain):
        walk(directory, "", directory.metadata().boundary)
        identity = chain[-1]
    return sorted(entries, key=lambda entry: entry.path), identity


def root_identity(root: str | os.PathLike) -> tuple[int, int]:
    with open_directory(root) as (_, chain):
        return chain[-1]


def read_manifest(path: str | os.PathLike) -> tuple[bytes, tuple[int, int]]:
    directory, name = _artifact_path(path)
    with open_directory(directory) as (parent, _):
        with parent.child(name) as node:
            metadata = node.metadata()
            _, _, content = _read_stable(node, MAX_MANIFEST_BYTES)
            _require_same(parent, name, metadata)
            assert content is not None
            return content, metadata.identity


def output_location(path: str | os.PathLike, forbidden_root=None,
                    protected: tuple[tuple[int, int], ...] = ()):
    """Validate an output and identify its parent/name and existing object."""
    directory, name = _artifact_path(path)
    with open_directory(directory) as (parent, chain):
        return _check_output(parent, chain, name, forbidden_root, protected)


def _check_output(parent, chain, name: str, forbidden_root, protected):
    if forbidden_root in chain:
        raise UnsafePath("Output must be outside the backup directory")
    try:
        with parent.child(name) as existing:
            metadata = existing.metadata()
            if metadata.directory or metadata.identity in protected:
                raise UnsafePath("Output conflicts with an input or directory")
            identity = metadata.identity
    except FileNotFoundError:
        identity = None
    return chain[-1], collision_key(name), identity


def atomic_write(path: str | os.PathLike, data: bytes, *,
                 forbidden_root=None, protected=(), expected_location=None) -> None:
    directory, name = _artifact_path(path)
    with open_directory(directory, writable=True) as (parent, chain):
        location = _check_output(parent, chain, name, forbidden_root, protected)
        if expected_location is not None and location != expected_location:
            raise ChangedDuringRead("Output destination was replaced")
        temporary = f".backup-integrity-{uuid.uuid4().hex}.tmp"
        with parent.create_temp(temporary) as node:
            published = False
            try:
                node.write(data)
                node.flush()
                if _check_output(parent, chain, name, forbidden_root, protected) != location:
                    raise ChangedDuringRead("Output destination changed before publication")
                node.publish(parent, temporary, name)
                published = True
            finally:
                if not published:
                    node.discard(parent, temporary)
