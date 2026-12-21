"""Shared Stage 1 types. No filesystem probes or native handle creation."""

from dataclasses import dataclass, field, replace
from enum import IntEnum, StrEnum
from typing import ClassVar, Protocol

from .errors import (
    BackendUnavailable,
    SourceAccountingIncomplete,
    SourceBudgetExceeded,
    Stage,
    UsageError,
)

MIB = 1024 * 1024
MAX_FILE_SIZE = (1 << 63) - 1
SOURCE_CHUNK = MIB
MAX_SOURCE_ID_BYTES = 128
STATE_LOCK_NAME = ".bie-lock"
RUNS_DIRECTORY_NAME = ".bie-runs"
STATE_TEMP_PREFIX = ".bie-tmp-"


class Command(StrEnum):
    CREATE = "create"
    VERIFY = "verify"
    COMPARE = "compare"
    SUMMARY = "summary"
    RECOVER = "recover"

    @property
    def has_source(self) -> bool:
        return self in (Command.CREATE, Command.VERIFY)

    @property
    def input_count(self) -> int:
        if self == Command.COMPARE:
            return 2
        if self in (Command.VERIFY, Command.SUMMARY):
            return 1
        return 0


class SourceMode(StrEnum):
    SEALED = "sealed"
    SNAPSHOT = "snapshot"


class TrustMode(StrEnum):
    REQUIRED = "required"
    DIAGNOSTIC = "diagnostic"


class Platform(StrEnum):
    WINDOWS = "windows"
    LINUX = "linux"


class ObjectKind(IntEnum):
    FILE = 1
    DIRECTORY = 2


class TreeId(IntEnum):
    ACTUAL = 1
    EXPECTED = 2
    LEFT = 3
    RIGHT = 4
    INPUT = 5


class Durability(StrEnum):
    NOT_APPLICABLE = "not_applicable"
    FILE_AND_DIRECTORY_FLUSHED = "file_and_directory_flushed"
    FILE_FLUSHED_NAMESPACE_UNCONFIRMED = "file_flushed_namespace_unconfirmed"
    UNCERTAIN = "uncertain"


class ManifestState(StrEnum):
    NOT_APPLICABLE = "not_applicable"
    NOT_PUBLISHED = "not_published"
    PUBLISHED = "published"
    UNCERTAIN = "uncertain"


class ReportState(StrEnum):
    NOT_REQUESTED = "not_requested"
    NOT_ATTEMPTED = "not_attempted"
    NOT_PUBLISHED = "not_published"
    PUBLISHED = "published"
    UNCERTAIN = "uncertain"


class StdoutDelivery(StrEnum):
    COMPLETE_LOCAL = "complete_local"
    FAILED = "failed"
    NOT_ATTEMPTED = "not_attempted"


class ReplacePolicy(StrEnum):
    NO_REPLACE = "no_replace"


@dataclass(frozen=True)
class ResourceLimits:
    """Approved RC1 ceilings; enforcement belongs to the owning stages."""

    source_files: int = 700_000
    source_directories: int = 700_000  # Includes the root.
    resident_rows: int = 1_400_000
    raw_path_bytes: int = 128 * MIB
    normalized_key_bytes: int = 256 * MIB
    max_key_bytes: int = 256 * 1024
    planning_charge: int = 768 * MIB
    max_manifest_bytes: int = 64 * MIB
    max_manifest_records: int = 700_000
    max_report_bytes: int = 128 * MIB
    json_token_bytes: int = 64 * 1024
    path_chars: int = 4096
    path_depth: int = 256
    handles: int = 768
    observation_bytes: int = 128
    page_size: int = 4096
    max_page_count: int = 262_144
    sqlite_heap_bytes: int = 32 * MIB
    sqlite_cache_bytes: int = 8 * MIB
    python_buffer_bytes: int = 32 * MIB
    peak_rss_bytes: int = 256 * MIB
    batch_rows: int = 32
    batch_bytes: int = MIB
    scratch_bytes: int = 2048 * MIB
    artifact_envelope_bytes: int = 1296 * MIB
    state_bytes: int = 4096 * MIB
    reservation_bytes: int = 1536 * MIB
    free_reserve_bytes: int = 256 * MIB
    auxiliary_bytes: int = 16 * MIB
    run_file_count: int = 32
    allocation_unit_bytes: int = 64 * 1024
    retained_runs: int = 20_000
    retained_entries: int = 100_000


RC1_LIMITS = ResourceLimits()


@dataclass(frozen=True)
class SourceContract:
    """Caller declaration only. The lease is external to the Engine."""

    root: str
    mode: SourceMode
    source_id: str
    max_source_bytes: int

    def __post_init__(self) -> None:
        if not isinstance(self.mode, SourceMode):
            raise UsageError()
        if type(self.root) is not str or not self.root or "\x00" in self.root:
            raise UsageError()
        try:
            valid_id = (
                type(self.source_id) is str
                and bool(self.source_id.strip())
                and len(self.source_id.encode("utf-8")) <= MAX_SOURCE_ID_BYTES
                and all(ord(char) >= 32 and ord(char) != 127 for char in self.source_id)
            )
        except UnicodeError:
            valid_id = False
        if not valid_id:
            raise UsageError()
        if type(self.max_source_bytes) is not int or not 0 <= self.max_source_bytes <= MAX_FILE_SIZE:
            raise UsageError()


@dataclass(frozen=True)
class SourceIOBudget:
    """Pure accounting snapshots. No read, retry, hashing or lease operation."""

    max_source_bytes: int
    source_bytes_read: int = 0
    accounting_complete: bool = True

    def __post_init__(self) -> None:
        if (
            type(self.max_source_bytes) is not int
            or type(self.source_bytes_read) is not int
            or not 0 <= self.source_bytes_read <= self.max_source_bytes <= MAX_FILE_SIZE
            or type(self.accounting_complete) is not bool
        ):
            raise ValueError("Invalid source accounting snapshot")

    @property
    def remaining(self) -> int:
        return self.max_source_bytes - self.source_bytes_read

    def read_limit(self, remaining_file: int) -> int:
        """Maximum legal request, with no request for an exhausted file."""
        if not self.accounting_complete:
            raise SourceAccountingIncomplete()
        if type(remaining_file) is not int or not 0 <= remaining_file <= MAX_FILE_SIZE:
            raise ValueError("Invalid observed file length")
        if remaining_file > self.remaining:
            raise SourceBudgetExceeded(stage=Stage.SOURCE_ADMISSION)
        return min(SOURCE_CHUNK, remaining_file, self.remaining)

    def charge(self, *, requested: int, returned: int) -> "SourceIOBudget":
        """Debit confirmed logical bytes; caller handles EOF and read failure."""
        if not self.accounting_complete:
            raise SourceAccountingIncomplete()
        if (
            type(requested) is not int or type(returned) is not int
            or not 0 <= returned <= requested <= min(SOURCE_CHUNK, self.remaining)
            or requested == 0
        ):
            raise SourceAccountingIncomplete()
        return replace(self, source_bytes_read=self.source_bytes_read + returned)

    def incomplete(self) -> "SourceIOBudget":
        """Record an unknown partial read without guessing its byte count."""
        return replace(self, accounting_complete=False)

    def as_dict(self) -> dict[str, str | bool]:
        return {
            "max_source_bytes": str(self.max_source_bytes),
            "source_bytes_read": str(self.source_bytes_read),
            "accounting_complete": self.accounting_complete,
        }


@dataclass(frozen=True)
class PhysicalIdentity:
    """Opaque NTFS volume/file ID or Linux device/inode/mount ID."""

    platform: Platform
    volume_or_device: int
    file_id: bytes | int
    mount_id: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.platform, Platform):
            raise ValueError("Unsupported identity platform")
        if type(self.volume_or_device) is not int or not 0 <= self.volume_or_device < 1 << 64:
            raise ValueError("Invalid volume or device identity")
        if self.platform == Platform.WINDOWS:
            if type(self.file_id) is not bytes or len(self.file_id) != 16 or self.mount_id is not None:
                raise ValueError("Invalid NTFS identity")
        elif self.platform == Platform.LINUX:
            if (
                type(self.file_id) is not int or not 0 <= self.file_id < 1 << 64
                or type(self.mount_id) is not int or not 0 <= self.mount_id < 1 << 64
            ):
                raise ValueError("Invalid Linux identity")
        else:
            raise ValueError("Unsupported identity platform")


@dataclass(frozen=True)
class Observation:
    """Bounded serialized metadata, including identity, from a native handle.

    The identity field is its typed view; a future RowIndex must store only
    the bounded payload, without duplicating identity in another record.
    """

    identity: PhysicalIdentity
    kind: ObjectKind
    payload: bytes

    def __post_init__(self) -> None:
        if not isinstance(self.kind, ObjectKind) or not isinstance(self.identity, PhysicalIdentity):
            raise ValueError("Invalid source object kind")
        if type(self.payload) is not bytes or len(self.payload) > RC1_LIMITS.observation_bytes:
            raise ValueError("Invalid observation length")


class PinnedHandle(Protocol):
    @property
    def identity(self) -> PhysicalIdentity: ...


class StateLock(Protocol):
    @property
    def held(self) -> bool: ...


class WindowsObjectRole(StrEnum):
    STATE_DIRECTORY = "state_directory"
    RUNS_DIRECTORY = "runs_directory"
    RUN_DIRECTORY = "run_directory"
    LOCK = "lock"
    STAGED_ARTIFACT = "staged_artifact"
    SQLITE_DB = "sqlite_db"

    @property
    def access_mask(self) -> int:
        return {
            WindowsObjectRole.STATE_DIRECTORY: 0x001200A7,
            WindowsObjectRole.RUNS_DIRECTORY: 0x001200A7,
            WindowsObjectRole.RUN_DIRECTORY: 0x001200A3,
            WindowsObjectRole.LOCK: 0x0012019F,
            WindowsObjectRole.STAGED_ARTIFACT: 0x00130197,
            WindowsObjectRole.SQLITE_DB: 0x0013019F,
        }[self]


@dataclass(frozen=True)
class WindowsSecurityProfile:
    """O02 proposal; SID bindings and effective rights remain unverified."""

    operator_sid: str | None = None
    primary_group_sid: str | None = None
    native_verified: bool = field(default=False, init=False)
    dacl_present: ClassVar[bool] = True
    dacl_protected: ClassVar[bool] = True
    ace_type: ClassVar[int] = 0x00
    ace_flags: ClassVar[int] = 0x00
    mandatory_label_sid: ClassVar[str] = "S-1-16-8192"
    mandatory_label_ace_type: ClassVar[int] = 0x11
    mandatory_label_flags: ClassVar[int] = 0x00
    mandatory_label_mask: ClassVar[int] = 0x00000001
    old_journal_handle_mask: ClassVar[int] = 0x00130081

    def __post_init__(self) -> None:
        # A supplied binding is only syntactically checked. The native token
        # and the approved SID's actual roles are a separate future gate.
        for value in (self.operator_sid, self.primary_group_sid):
            if value is None:
                continue
            if type(value) is not str or len(value) > 184:
                raise ValueError("Invalid SID binding")
            parts = value.split("-")
            if not 4 <= len(parts) <= 18 or parts[:2] != ["S", "1"]:
                raise ValueError("Invalid SID binding")
            numbers = parts[2:]
            if any(
                not item.isascii() or not item.isdecimal()
                or (len(item) > 1 and item.startswith("0"))
                for item in numbers
            ):
                raise ValueError("Invalid SID binding")
            if int(numbers[0]) >= 1 << 48 or any(int(item) >= 1 << 32 for item in numbers[1:]):
                raise ValueError("Invalid SID binding")

    @property
    def binding_pending(self) -> bool:
        return self.operator_sid is None or self.primary_group_sid is None

    def require_native_verified(self) -> None:
        raise BackendUnavailable(stage=Stage.STATE_ADMISSION)


@dataclass(frozen=True)
class LinuxSecurityProfile:
    """O02 proposal; exact ordinary UID/GID and xattr policy need native QA."""

    uid: int | None = None
    gid: int | None = None
    native_verified: bool = field(default=False, init=False)
    directory_mode: ClassVar[int] = 0o700
    file_mode: ClassVar[int] = 0o600
    umask: ClassVar[int] = 0o077
    extended_acl_allowed: ClassVar[bool] = False
    default_acl_allowed: ClassVar[bool] = False
    allowed_xattrs: ClassVar[tuple[str, ...]] = ()

    def __post_init__(self) -> None:
        for value in (self.uid, self.gid):
            if value is not None and (type(value) is not int or not 0 < value < 1 << 32):
                raise ValueError("An ordinary nonzero UID/GID is required")

    @property
    def binding_pending(self) -> bool:
        return self.uid is None or self.gid is None

    def require_native_verified(self) -> None:
        raise BackendUnavailable(stage=Stage.STATE_ADMISSION)


@dataclass(frozen=True)
class Metadata:
    identity: tuple[int, int]
    directory: bool
    size: int
    modified: int
    changed: int
    links: int
    mount_id: int | None = None

    @property
    def boundary(self) -> tuple[int, int | None]:
        return self.identity[0], self.mount_id
