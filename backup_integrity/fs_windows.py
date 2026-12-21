"""Windows handle-relative NT filesystem access without reparse traversal.

Only local drive paths are supported. Directory enumeration and child opens
use the already-open directory handle, including during concurrent renames.
"""

import ctypes as C
from ctypes import wintypes as W

from .errors import UnsafePath
from .fs_types import Metadata

_kernel = C.WinDLL("kernel32", use_last_error=True)
_nt = C.WinDLL("ntdll")
_INVALID = C.c_void_p(-1).value
_READ = 0x0001
_WRITE = 0x0002
_TRAVERSE = 0x0020
_ATTRIBUTES = 0x0080
_DELETE = 0x00010000
_SYNCHRONIZE = 0x00100000
_SHARE_READ = 1
_SHARE_WRITE = 2
_SHARE_DELETE = 4
_DIRECTORY = 0x10
_REPARSE = 0x400
_FILE_OPEN = 1
_FILE_CREATE = 2
_FILE_DIRECTORY_FILE = 1
_FILE_NON_DIRECTORY_FILE = 0x40
_FILE_OPEN_REPARSE_POINT = 0x00200000
_FILE_SYNCHRONOUS_IO_NONALERT = 0x20
_OBJ_DONT_REPARSE = 0x1000


class UnicodeString(C.Structure):
    _fields_ = [("length", W.USHORT), ("maximum_length", W.USHORT),
                ("buffer", C.c_void_p)]


class ObjectAttributes(C.Structure):
    _fields_ = [("length", W.ULONG), ("root", W.HANDLE),
                ("name", C.POINTER(UnicodeString)), ("attributes", W.ULONG),
                ("security", C.c_void_p), ("qos", C.c_void_p)]


class IoStatusBlock(C.Structure):
    _fields_ = [("status", C.c_void_p), ("information", C.c_size_t)]


class BasicInfo(C.Structure):
    _fields_ = [("creation", C.c_int64), ("access", C.c_int64),
                ("write", C.c_int64), ("change", C.c_int64),
                ("attributes", W.DWORD)]


class StandardInfo(C.Structure):
    _fields_ = [("allocation", C.c_int64), ("size", C.c_int64),
                ("links", W.DWORD), ("delete_pending", C.c_ubyte),
                ("directory", C.c_ubyte)]


class FileIdInfo(C.Structure):
    _fields_ = [("volume", C.c_uint64), ("file_id", C.c_ubyte * 16)]


class DirectoryInfo(C.Structure):
    _fields_ = [("next_offset", W.DWORD), ("index", W.DWORD),
                ("creation", C.c_int64), ("access", C.c_int64),
                ("write", C.c_int64), ("change", C.c_int64),
                ("size", C.c_int64), ("allocation", C.c_int64),
                ("attributes", W.DWORD), ("name_length", W.DWORD),
                ("ea_size", W.DWORD), ("short_length", C.c_byte),
                ("short_name", W.WCHAR * 12), ("file_id", C.c_int64),
                ("name", W.WCHAR * 1)]


class RenameInfo(C.Structure):
    _fields_ = [("replace", W.BOOL), ("root", W.HANDLE),
                ("name_length", W.DWORD), ("name", W.WCHAR * 1)]


def _function(library, name, result, *arguments):
    function = getattr(library, name)
    function.restype = result
    function.argtypes = arguments
    return function


_close = _function(_kernel, "CloseHandle", W.BOOL, W.HANDLE)
_create = _function(_kernel, "CreateFileW", W.HANDLE, W.LPCWSTR, W.DWORD,
                    W.DWORD, C.c_void_p, W.DWORD, W.DWORD, W.HANDLE)
_drive_type = _function(_kernel, "GetDriveTypeW", W.UINT, W.LPCWSTR)
_get_info = _function(_kernel, "GetFileInformationByHandleEx", W.BOOL,
                      W.HANDLE, C.c_int, C.c_void_p, W.DWORD)
_set_info = _function(_kernel, "SetFileInformationByHandle", W.BOOL,
                      W.HANDLE, C.c_int, C.c_void_p, W.DWORD)
_file_type = _function(_kernel, "GetFileType", W.DWORD, W.HANDLE)
_read = _function(_kernel, "ReadFile", W.BOOL, W.HANDLE, C.c_void_p, W.DWORD,
                  C.POINTER(W.DWORD), C.c_void_p)
_write = _function(_kernel, "WriteFile", W.BOOL, W.HANDLE, C.c_void_p, W.DWORD,
                   C.POINTER(W.DWORD), C.c_void_p)
_flush = _function(_kernel, "FlushFileBuffers", W.BOOL, W.HANDLE)
_nt_create = _function(_nt, "NtCreateFile", W.LONG, C.POINTER(W.HANDLE),
                       W.DWORD, C.POINTER(ObjectAttributes), C.POINTER(IoStatusBlock),
                       C.c_void_p, W.DWORD, W.DWORD, W.DWORD, W.DWORD,
                       C.c_void_p, W.DWORD)
_nt_error = _function(_nt, "RtlNtStatusToDosError", W.ULONG, W.LONG)
_nt_set_info = _function(_nt, "NtSetInformationFile", W.LONG, W.HANDLE,
                         C.POINTER(IoStatusBlock), C.c_void_p, W.ULONG, W.ULONG)


def _check(success: int) -> None:
    if not success:
        raise C.WinError(C.get_last_error())


def _relative_open(parent, name: str, access: int, share: int,
                   disposition: int, options: int):
    encoded = name.encode("utf-16-le")
    if not encoded or len(encoded) > 65532:
        raise UnsafePath("Unsupported Windows path length")
    buffer = C.create_string_buffer(encoded + b"\0\0")
    string = UnicodeString(len(encoded), len(encoded) + 2, C.addressof(buffer))
    attributes = ObjectAttributes(C.sizeof(ObjectAttributes), parent, C.pointer(string),
                                  _OBJ_DONT_REPARSE, None, None)
    result = W.HANDLE()
    status_block = IoStatusBlock()
    status = _nt_create(C.byref(result), access | _SYNCHRONIZE, C.byref(attributes),
                        C.byref(status_block), None, 0, share, disposition,
                        options | _FILE_OPEN_REPARSE_POINT | _FILE_SYNCHRONOUS_IO_NONALERT,
                        None, 0)
    if status < 0:
        raise C.WinError(_nt_error(status))
    return Node(result.value)


class Node:
    def __init__(self, handle: int):
        self.handle = handle

    def __enter__(self):
        return self

    def __exit__(self, *_args):
        _check(_close(self.handle))

    def _info(self, info_class: int, structure):
        result = structure()
        _check(_get_info(self.handle, info_class, C.byref(result), C.sizeof(result)))
        return result

    def metadata(self) -> Metadata:
        basic = self._info(0, BasicInfo)
        if basic.attributes & _REPARSE or _file_type(self.handle) != 1:
            raise UnsafePath("Reparse point or unsupported filesystem object")
        standard = self._info(1, StandardInfo)
        identity = self._info(18, FileIdInfo)
        if standard.delete_pending:
            raise UnsafePath("Filesystem object is pending deletion")
        if not standard.directory and standard.links != 1:
            raise UnsafePath("Hard-linked file is unsupported")
        file_id = int.from_bytes(bytes(identity.file_id), "little")
        if not file_id:
            raise UnsafePath("Filesystem object has no stable identity")
        return Metadata((identity.volume, file_id),
                        bool(standard.directory), standard.size, basic.write,
                        basic.change, standard.links)

    def names(self) -> list[str]:
        buffer = C.create_string_buffer(64 * 1024)
        result = []
        info_class = 11  # FileIdBothDirectoryRestartInfo
        while True:
            if not _get_info(self.handle, info_class, buffer, C.sizeof(buffer)):
                error = C.get_last_error()
                if error == 18:  # ERROR_NO_MORE_FILES
                    return result
                raise C.WinError(error)
            info_class = 10
            offset = 0
            while True:
                header = DirectoryInfo.name.offset
                if offset + C.sizeof(DirectoryInfo) > C.sizeof(buffer):
                    raise UnsafePath("Malformed directory enumeration")
                item = DirectoryInfo.from_buffer(buffer, offset)
                end = offset + header + item.name_length
                if item.name_length % 2 or not item.name_length or end > C.sizeof(buffer):
                    raise UnsafePath("Malformed directory name")
                name = bytes(buffer[offset + header:end]).decode("utf-16-le")
                if name not in (".", ".."):
                    result.append(name)
                if not item.next_offset:
                    break
                if item.next_offset < header + item.name_length or offset + item.next_offset >= C.sizeof(buffer):
                    raise UnsafePath("Malformed directory enumeration offset")
                offset += item.next_offset

    def child(self, name: str, *, directory: bool = False, traverse: bool = False,
              writable: bool = False):
        access = _ATTRIBUTES | (_TRAVERSE if traverse else _READ)
        if writable:
            access |= _WRITE | _TRAVERSE
        options = _FILE_DIRECTORY_FILE if directory else 0
        # A non-directory open uses read sharing only, preventing a concurrent
        # writer or delete/rename while the file is hashed.
        share = _SHARE_READ | _SHARE_WRITE if directory else _SHARE_READ
        node = _relative_open(self.handle, name, access, share, _FILE_OPEN, options)
        try:
            node.metadata()
            return node
        except BaseException:
            node.__exit__()
            raise

    def read(self, length: int) -> bytes:
        buffer = C.create_string_buffer(length)
        count = W.DWORD()
        _check(_read(self.handle, buffer, length, C.byref(count), None))
        return C.string_at(buffer, count.value)

    def create_temp(self, name: str):
        return _relative_open(self.handle, name, _WRITE | _ATTRIBUTES | _DELETE,
                              _SHARE_READ, _FILE_CREATE, _FILE_NON_DIRECTORY_FILE)

    def write(self, data: bytes) -> None:
        for offset in range(0, len(data), 1024 * 1024):
            block = data[offset:offset + 1024 * 1024]
            count = W.DWORD()
            _check(_write(self.handle, block, len(block), C.byref(count), None))
            if count.value != len(block):
                raise OSError("Short write")

    def flush(self) -> None:
        _check(_flush(self.handle))

    def publish(self, parent, temporary: str, destination: str) -> None:
        encoded = destination.encode("utf-16-le")
        buffer = C.create_string_buffer(C.sizeof(RenameInfo) + len(encoded))
        info = RenameInfo.from_buffer(buffer)
        info.replace = True
        # A simple relative name with a null RootDirectory renames within
        # the source file's directory.
        info.root = None
        info.name_length = len(encoded)
        C.memmove(C.addressof(buffer) + RenameInfo.name.offset, encoded, len(encoded))
        status_block = IoStatusBlock()
        status = _nt_set_info(self.handle, C.byref(status_block), buffer,
                              C.sizeof(buffer), 10)  # FileRenameInformation
        if status < 0:
            raise C.WinError(_nt_error(status))

    def discard(self, parent, temporary: str) -> None:
        # If interrupted immediately after the rename, the original temporary
        # name no longer exists. Never mark the published destination for deletion.
        try:
            current = _relative_open(parent.handle, temporary, _ATTRIBUTES,
                                     _SHARE_READ | _SHARE_WRITE | _SHARE_DELETE,
                                     _FILE_OPEN, _FILE_NON_DIRECTORY_FILE)
        except FileNotFoundError:
            return
        with current:
            if current.metadata().identity != self.metadata().identity:
                raise UnsafePath("Temporary output identity changed")
        delete = W.BOOL(True)
        _check(_set_info(self.handle, 4, C.byref(delete), C.sizeof(delete)))


def open_anchor(anchor: str) -> Node:
    if _drive_type(anchor) not in (2, 3, 6):
        raise UnsafePath("Unsupported or non-local Windows drive")
    handle = _create(anchor, _TRAVERSE | _ATTRIBUTES | _SYNCHRONIZE,
                     _SHARE_READ | _SHARE_WRITE, None, 3,
                     0x02000000 | _FILE_OPEN_REPARSE_POINT, None)
    if handle == _INVALID:
        raise C.WinError(C.get_last_error())
    node = Node(handle)
    try:
        node.metadata()
        return node
    except BaseException:
        node.__exit__()
        raise
