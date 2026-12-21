"""Linux descriptor-relative filesystem access with mount-boundary checks."""

import ctypes
import os
import stat
import sys

from .errors import ChangedDuringRead, UnsafePath
from .fs_types import Metadata


class _StatxTimestamp(ctypes.Structure):
    _fields_ = [("seconds", ctypes.c_int64), ("nanoseconds", ctypes.c_uint32),
                ("reserved", ctypes.c_int32)]


class _Statx(ctypes.Structure):
    # Linux statx ABI is 256 bytes. Fields following stx_mnt_id are unused.
    _fields_ = [
        ("mask", ctypes.c_uint32), ("block_size", ctypes.c_uint32),
        ("attributes", ctypes.c_uint64), ("links", ctypes.c_uint32),
        ("uid", ctypes.c_uint32), ("gid", ctypes.c_uint32),
        ("mode", ctypes.c_uint16), ("reserved0", ctypes.c_uint16),
        ("inode", ctypes.c_uint64), ("size", ctypes.c_uint64),
        ("blocks", ctypes.c_uint64), ("attributes_mask", ctypes.c_uint64),
        ("access", _StatxTimestamp), ("birth", _StatxTimestamp),
        ("change", _StatxTimestamp), ("modify", _StatxTimestamp),
        ("rdev_major", ctypes.c_uint32), ("rdev_minor", ctypes.c_uint32),
        ("dev_major", ctypes.c_uint32), ("dev_minor", ctypes.c_uint32),
        ("mount_id", ctypes.c_uint64), ("unused", ctypes.c_ubyte * 104),
    ]


def _mount_id(fd: int) -> int:
    if sys.platform != "linux" or ctypes.sizeof(_Statx) != 256 or _Statx.mount_id.offset != 144:
        raise UnsafePath("Supported Linux mount identity API is unavailable")
    try:
        statx = ctypes.CDLL(None, use_errno=True).statx
    except AttributeError as exc:
        raise UnsafePath("Linux statx API is unavailable") from exc
    statx.argtypes = [ctypes.c_int, ctypes.c_char_p, ctypes.c_int,
                      ctypes.c_uint, ctypes.POINTER(_Statx)]
    statx.restype = ctypes.c_int
    info = _Statx()
    # AT_EMPTY_PATH observes the opened descriptor; STATX_MNT_ID distinguishes
    # bind mounts even when st_dev and st_ino are identical.
    if statx(fd, b"", 0x1000 | 0x100, 0x1000, ctypes.byref(info)) != 0:
        error = ctypes.get_errno()
        raise OSError(error, "Mount identity query failed")
    if not info.mask & 0x1000 or not info.mount_id:
        raise UnsafePath("Filesystem mount identity could not be established")
    return info.mount_id


def _validate_mode(mode: int) -> None:
    if not (stat.S_ISDIR(mode) or stat.S_ISREG(mode)):
        raise UnsafePath("Symbolic link or unsupported filesystem object")


class Node:
    def __init__(self, fd: int):
        self.fd = fd
        self.mount_id = None

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        os.close(self.fd)

    def metadata(self) -> Metadata:
        info = os.fstat(self.fd)
        _validate_mode(info.st_mode)
        if not info.st_ino:
            raise UnsafePath("Filesystem object has no stable identity")
        directory = stat.S_ISDIR(info.st_mode)
        if not directory and info.st_nlink != 1:
            raise UnsafePath("Hard-linked file is unsupported")
        if self.mount_id is None:
            self.mount_id = _mount_id(self.fd)
        return Metadata((info.st_dev, info.st_ino), directory, info.st_size,
                        info.st_mtime_ns, info.st_ctime_ns, info.st_nlink, self.mount_id)

    def names(self) -> list[str]:
        return os.listdir(self.fd)

    def child(self, name: str, *, directory: bool = False, traverse: bool = False,
              writable: bool = False):
        before = os.stat(name, dir_fd=self.fd, follow_symlinks=False)
        _validate_mode(before.st_mode)
        flags = os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK
        if directory or stat.S_ISDIR(before.st_mode):
            flags |= os.O_DIRECTORY
        fd = os.open(name, flags, dir_fd=self.fd)
        try:
            after = os.fstat(fd)
            if (before.st_dev, before.st_ino, before.st_mode) != (
                    after.st_dev, after.st_ino, after.st_mode):
                raise ChangedDuringRead("Filesystem object was replaced during open")
            node = Node(fd)
            node.metadata()
            return node
        except BaseException:
            os.close(fd)
            raise

    def read(self, length: int) -> bytes:
        return os.read(self.fd, length)

    def create_temp(self, name: str):
        info = os.fstat(self.fd)
        if info.st_uid != os.geteuid() or info.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
            raise UnsafePath("Output directory must be owned by the user and private to writers")
        fd = os.open(name, os.O_CREAT | os.O_EXCL | os.O_WRONLY | os.O_NOFOLLOW,
                     0o600, dir_fd=self.fd)
        return Node(fd)

    def write(self, data: bytes) -> None:
        view = memoryview(data)
        while view:
            written = os.write(self.fd, view)
            if not written:
                raise OSError("Zero-byte write")
            view = view[written:]

    def flush(self) -> None:
        os.fsync(self.fd)

    def publish(self, parent, temporary: str, destination: str) -> None:
        info = os.stat(temporary, dir_fd=parent.fd, follow_symlinks=False)
        if (info.st_dev, info.st_ino) != self.metadata().identity:
            raise UnsafePath("Temporary output identity changed")
        os.replace(temporary, destination, src_dir_fd=parent.fd, dst_dir_fd=parent.fd)
        info = os.stat(destination, dir_fd=parent.fd, follow_symlinks=False)
        if (info.st_dev, info.st_ino) != self.metadata().identity:
            raise ChangedDuringRead("Published output identity changed")

    def discard(self, parent, temporary: str) -> None:
        # Refuse to unlink a replacement created by someone else.
        try:
            info = os.stat(temporary, dir_fd=parent.fd, follow_symlinks=False)
        except FileNotFoundError:
            return  # Publication may already have completed.
        if (info.st_dev, info.st_ino) != self.metadata().identity:
            raise UnsafePath("Temporary output identity changed")
        os.unlink(temporary, dir_fd=parent.fd)


def open_anchor(anchor: str) -> Node:
    if not (hasattr(os, "O_NOFOLLOW") and hasattr(os, "O_DIRECTORY")):
        raise UnsafePath("Required no-follow primitives are unavailable")
    if not {os.open, os.stat, os.unlink, os.rename}.issubset(os.supports_dir_fd):
        raise UnsafePath("Required descriptor-relative operations are unavailable")
    if os.stat not in os.supports_follow_symlinks:
        raise UnsafePath("Required no-follow metadata operations are unavailable")
    if os.listdir not in os.supports_fd:
        raise UnsafePath("Descriptor-relative directory listing is unavailable")
    return Node(os.open(anchor, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW))
