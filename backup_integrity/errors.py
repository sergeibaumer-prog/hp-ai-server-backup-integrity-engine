"""Stable, safe error and exit-code contract for v1.1."""

from enum import IntEnum, StrEnum


class ExitCode(IntEnum):
    OK = 0
    DIFFERENCES = 1
    USAGE = 2
    INVALID_MANIFEST = 3
    OPERATION_ERROR = 4
    INTERRUPTED = 130


class Stage(StrEnum):
    ARGUMENTS = "arguments"
    PREFLIGHT = "preflight"
    STATE_ADMISSION = "state_admission"
    MANIFEST_TRUST = "manifest_trust"
    MANIFEST_DECODE = "manifest_decode"
    SOURCE_ADMISSION = "source_admission"
    SOURCE_READ = "source_read"
    SOURCE_FINAL = "source_final"
    INDEX = "index"
    RESULT = "result"
    MANIFEST_PUBLICATION = "manifest_publication"
    REPORT_PUBLICATION = "report_publication"
    JOURNAL = "journal"
    RECOVERY = "recovery"
    CLEANUP = "cleanup"
    STDOUT = "stdout"
    STDERR = "stderr"


class ErrorKind(StrEnum):
    USAGE = "usage"
    INVALID_MANIFEST = "invalid_manifest"
    TRUSTED_DIGEST_MISSING = "trusted_digest_missing"
    TRUSTED_DIGEST_INVALID = "trusted_digest_invalid"
    TRUSTED_DIGEST_MISMATCH = "trusted_digest_mismatch"
    BACKEND_UNAVAILABLE = "backend_unavailable"
    UNSAFE_PATH = "unsafe_path"
    CHANGED_DURING_READ = "changed_during_read"
    UNSUPPORTED_FILESYSTEM = "unsupported_filesystem"
    UNSUPPORTED_SECURITY_PROFILE = "unsupported_security_profile"
    UNSUPPORTED_STREAM = "unsupported_stream"
    UNSUPPORTED_PATH = "unsupported_path"
    BUSY = "busy"
    DUPLICATE_OPERATION = "duplicate_operation"
    DESTINATION_CONFLICT = "destination_conflict"
    RESOURCE_LIMIT = "resource_limit"
    SOURCE_BYTE_BUDGET_EXCEEDED = "source_byte_budget_exceeded"
    SOURCE_ACCOUNTING_INCOMPLETE = "source_accounting_incomplete"
    DURABILITY_UNSUPPORTED = "durability_unsupported"
    OPERATION_FAILED = "operation_failed"
    REPORT_WRITE_FAILED = "report_write_failed"
    PUBLICATION_UNCERTAIN = "publication_uncertain"
    RECOVERY_INDETERMINATE = "recovery_indeterminate"
    CLEANUP_PENDING = "cleanup_pending"
    STDOUT_DELIVERY_FAILED = "stdout_delivery_failed"
    STDERR_DELIVERY_FAILED = "stderr_delivery_failed"
    INTERRUPTED = "interrupted"

    @property
    def exit_code(self) -> ExitCode:
        if self == ErrorKind.USAGE:
            return ExitCode.USAGE
        if self in (
            ErrorKind.INVALID_MANIFEST,
            ErrorKind.TRUSTED_DIGEST_MISSING,
            ErrorKind.TRUSTED_DIGEST_INVALID,
            ErrorKind.TRUSTED_DIGEST_MISMATCH,
        ):
            return ExitCode.INVALID_MANIFEST
        if self == ErrorKind.INTERRUPTED:
            return ExitCode.INTERRUPTED
        return ExitCode.OPERATION_ERROR


# Wire messages are fixed text. Exception diagnostics, paths and argument
# values are never used as report or completion messages.
_MESSAGES = {
    ErrorKind.USAGE: "Invalid command arguments",
    ErrorKind.INVALID_MANIFEST: "Invalid manifest",
    ErrorKind.TRUSTED_DIGEST_MISSING: "Required trusted SHA-256 is missing",
    ErrorKind.TRUSTED_DIGEST_INVALID: "Malformed trusted SHA-256",
    ErrorKind.TRUSTED_DIGEST_MISMATCH: "Trusted manifest SHA-256 mismatch",
    ErrorKind.BACKEND_UNAVAILABLE: "Required backend is not implemented in Stage 1",
    ErrorKind.UNSAFE_PATH: "Unsafe or invalid path",
    ErrorKind.CHANGED_DURING_READ: "Source object changed during observation",
    ErrorKind.UNSUPPORTED_FILESYSTEM: "Unsupported filesystem or capability",
    ErrorKind.UNSUPPORTED_SECURITY_PROFILE: "Security profile could not be established",
    ErrorKind.UNSUPPORTED_STREAM: "Unsupported file stream",
    ErrorKind.UNSUPPORTED_PATH: "Path exceeds native operating limits",
    ErrorKind.BUSY: "State is locked by another operation",
    ErrorKind.DUPLICATE_OPERATION: "Operation identifier has already been used",
    ErrorKind.DESTINATION_CONFLICT: "Destination conflicts with a protected artifact",
    ErrorKind.RESOURCE_LIMIT: "Operation resource limit exceeded",
    ErrorKind.SOURCE_BYTE_BUDGET_EXCEEDED: "Source byte budget exceeded",
    ErrorKind.SOURCE_ACCOUNTING_INCOMPLETE: "Source read accounting is incomplete",
    ErrorKind.DURABILITY_UNSUPPORTED: "Requested durability is unsupported",
    ErrorKind.OPERATION_FAILED: "Operation failed",
    ErrorKind.REPORT_WRITE_FAILED: "Report publication failed",
    ErrorKind.PUBLICATION_UNCERTAIN: "Publication outcome is uncertain",
    ErrorKind.RECOVERY_INDETERMINATE: "Recovery outcome is indeterminate",
    ErrorKind.CLEANUP_PENDING: "Required cleanup is pending",
    ErrorKind.STDOUT_DELIVERY_FAILED: "Stdout delivery failed",
    ErrorKind.STDERR_DELIVERY_FAILED: "Completion delivery failed",
    ErrorKind.INTERRUPTED: "Operation interrupted",
}


class IntegrityError(Exception):
    """Controlled error. Legacy diagnostic text remains internal."""

    default_kind = ErrorKind.OPERATION_FAILED
    default_stage = Stage.PREFLIGHT

    def __init__(
        self,
        message: str | None = None,
        *,
        kind: ErrorKind | None = None,
        stage: Stage | None = None,
        platform_code: int | None = None,
    ) -> None:
        self.kind = self.default_kind if kind is None else ErrorKind(kind)
        self.stage = self.default_stage if stage is None else Stage(stage)
        if platform_code is not None and (
            type(platform_code) is not int or not -(1 << 31) <= platform_code < (1 << 32)
        ):
            raise ValueError("Invalid platform error code")
        self.platform_code = platform_code
        super().__init__(message if message is not None else _MESSAGES[self.kind])

    @property
    def exit_code(self) -> ExitCode:
        return self.kind.exit_code

    def as_report_error(self) -> dict[str, str | int]:
        value: dict[str, str | int] = {
            "kind": self.kind.value,
            "message": _MESSAGES[self.kind],
            "stage": self.stage.value,
        }
        if self.platform_code is not None:
            value["platform_code"] = self.platform_code
        return value


class UsageError(IntegrityError):
    default_kind = ErrorKind.USAGE
    default_stage = Stage.ARGUMENTS


class InvalidManifest(IntegrityError):
    default_kind = ErrorKind.INVALID_MANIFEST
    default_stage = Stage.MANIFEST_DECODE


class UnsafePath(IntegrityError):
    default_kind = ErrorKind.UNSAFE_PATH


class ChangedDuringRead(IntegrityError):
    default_kind = ErrorKind.CHANGED_DURING_READ
    default_stage = Stage.SOURCE_READ


class BackendUnavailable(IntegrityError):
    default_kind = ErrorKind.BACKEND_UNAVAILABLE


class SourceBudgetExceeded(IntegrityError):
    default_kind = ErrorKind.SOURCE_BYTE_BUDGET_EXCEEDED
    default_stage = Stage.SOURCE_READ


class SourceAccountingIncomplete(IntegrityError):
    default_kind = ErrorKind.SOURCE_ACCOUNTING_INCOMPLETE
    default_stage = Stage.SOURCE_READ
