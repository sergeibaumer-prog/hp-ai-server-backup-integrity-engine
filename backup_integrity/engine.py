"""Stage 1 request, context and result contracts.

The public execution path is deliberately unavailable until the native
backend, bounded index, source pipeline and publisher have passed their gates.
"""

import hashlib
import uuid
from collections.abc import Iterable, Iterator, Mapping
from dataclasses import dataclass, field
from datetime import datetime, timezone
from enum import StrEnum
from heapq import merge
from pathlib import PurePath
from types import MappingProxyType
from typing import Literal, NoReturn, Protocol, TypedDict

from .errors import (
    BackendUnavailable, ErrorKind, ExitCode, IntegrityError, InvalidManifest,
    Stage, UnsafePath, UsageError,
)
from .fs_types import (
    Command, Durability, LinuxSecurityProfile, ManifestState, ObjectKind,
    Observation, PinnedHandle, RC1_LIMITS, ReplacePolicy, ReportState,
    ResourceLimits, SourceContract, SourceIOBudget, SourceMode, StateLock,
    StdoutDelivery, TreeId, TrustMode, WindowsSecurityProfile,
    RUNS_DIRECTORY_NAME, STATE_LOCK_NAME, STATE_TEMP_PREFIX,
)
from .manifest import (
    Entry, MAX_FILE_SIZE, encode_manifest, is_canonical_digest,
    normalize_trusted_digest,
)
from .paths import collision_key, split_path, validate_component

REPORT_SCHEMA = "backup-integrity/report/v1.1"
COMPLETION_SCHEMA = "backup-integrity/completion/v1.1"
COVERAGE_PROFILE = "regular-file-data/v1"


def canonical_operation_id(value: str) -> str:
    """Canonical lowercase RFC variant UUIDv4; no alternate spellings."""
    if type(value) is not str or len(value) != 36:
        raise UsageError()
    try:
        parsed = uuid.UUID(value)
    except ValueError as exc:
        raise UsageError() from exc
    if parsed.version != 4 or parsed.variant != uuid.RFC_4122 or str(parsed) != value:
        raise UsageError()
    return value


def new_operation_id() -> str:
    return str(uuid.uuid4())


def validate_path_argument(value: str) -> None:
    """Lexical argument sanity only; never resolve or open a filesystem path."""
    try:
        valid = (
            type(value) is str
            and bool(value)
            and len(value.encode("utf-8")) <= RC1_LIMITS.json_token_bytes
            and all(ord(char) >= 32 and ord(char) != 127 for char in value)
        )
    except UnicodeError:
        valid = False
    if not valid:
        raise UnsafePath(stage=Stage.ARGUMENTS)


def validate_publication_name(name: str) -> None:
    validate_path_argument(name)
    try:
        validate_component(name)
    except UnsafePath as exc:
        raise UnsafePath(stage=Stage.ARGUMENTS) from exc
    key = collision_key(name)
    if key in (STATE_LOCK_NAME, RUNS_DIRECTORY_NAME) or key.startswith(STATE_TEMP_PREFIX):
        raise IntegrityError(kind=ErrorKind.DESTINATION_CONFLICT, stage=Stage.ARGUMENTS)


@dataclass(frozen=True)
class OperationIdentity:
    command: Command
    operation_id: str

    def __post_init__(self) -> None:
        if not isinstance(self.command, Command):
            raise UsageError()
        canonical_operation_id(self.operation_id)


@dataclass(frozen=True)
class TrustPolicy:
    mode: TrustMode
    expected: tuple[str | None, ...]

    def __post_init__(self) -> None:
        if not isinstance(self.mode, TrustMode) or type(self.expected) is not tuple:
            raise UsageError()
        if len(self.expected) not in (1, 2):
            raise UsageError()
        normalized = tuple(
            normalize_trusted_digest(value) if value is not None else None
            for value in self.expected
        )
        if self.mode == TrustMode.REQUIRED and any(value is None for value in normalized):
            raise InvalidManifest(kind=ErrorKind.TRUSTED_DIGEST_MISSING, stage=Stage.MANIFEST_TRUST)
        object.__setattr__(self, "expected", normalized)


@dataclass(frozen=True)
class OperationRequest:
    identity: OperationIdentity
    state_dir: str
    source: SourceContract | None = None
    input_paths: tuple[str, ...] = ()
    manifest_name: str | None = None
    report_name: str | None = None
    trust: TrustPolicy | None = None
    require_durable: bool = False
    replace_policy: ReplacePolicy = ReplacePolicy.NO_REPLACE
    recovery_run_id: str | None = None
    cleanup_temporary: bool = False

    @property
    def command(self) -> Command:
        return self.identity.command

    @property
    def operation_id(self) -> str:
        return self.identity.operation_id

    def __post_init__(self) -> None:
        if not isinstance(self.identity, OperationIdentity):
            raise UsageError()
        validate_path_argument(self.state_dir)
        if type(self.require_durable) is not bool or type(self.cleanup_temporary) is not bool:
            raise UsageError()
        if self.replace_policy is not ReplacePolicy.NO_REPLACE:
            raise UsageError()
        if self.command.has_source != (self.source is not None):
            raise UsageError()
        if self.source is not None:
            if not isinstance(self.source, SourceContract):
                raise UsageError()
            validate_path_argument(self.source.root)
        if type(self.input_paths) is not tuple or len(self.input_paths) != self.command.input_count:
            raise UsageError()
        for path in self.input_paths:
            validate_path_argument(path)
        if self.command.input_count:
            if not isinstance(self.trust, TrustPolicy) or len(self.trust.expected) != self.command.input_count:
                raise UsageError()
        elif self.trust is not None:
            raise UsageError()
        if (self.command == Command.CREATE) != (self.manifest_name is not None):
            raise UsageError()
        for name in (self.manifest_name, self.report_name):
            if name is not None:
                validate_publication_name(name)
        if self.manifest_name is not None and self.report_name is not None:
            if collision_key(self.manifest_name) == collision_key(self.report_name):
                raise IntegrityError(kind=ErrorKind.DESTINATION_CONFLICT, stage=Stage.ARGUMENTS)
        if self.report_name is not None:
            for path in self.input_paths:
                candidate = PurePath(path)
                if (
                    candidate.parent == PurePath(self.state_dir)
                    and collision_key(candidate.name) == collision_key(self.report_name)
                ):
                    raise IntegrityError(kind=ErrorKind.DESTINATION_CONFLICT, stage=Stage.ARGUMENTS)
        if self.command == Command.RECOVER:
            if self.report_name is not None or self.require_durable or self.recovery_run_id is None:
                raise UsageError()
            canonical_operation_id(self.recovery_run_id)
            if self.recovery_run_id == self.operation_id:
                raise UsageError()
        elif self.recovery_run_id is not None or self.cleanup_temporary:
            raise UsageError()
        if self.require_durable and self.command != Command.CREATE and self.report_name is None:
            raise UsageError()


@dataclass(frozen=True)
class OperationContext:
    """Context boundary for later backends. Stage 1 never proves a handle."""

    request: OperationRequest
    source_budget: SourceIOBudget | None = None
    pinned_root: PinnedHandle | None = None
    pinned_state: PinnedHandle | None = None
    protected_inputs: tuple[PinnedHandle, ...] = ()
    state_lock: StateLock | None = None
    security_profile: WindowsSecurityProfile | LinuxSecurityProfile | None = None
    limits: ResourceLimits = field(default=RC1_LIMITS, init=False)
    native_verified: bool = field(default=False, init=False)

    def __post_init__(self) -> None:
        if not isinstance(self.request, OperationRequest):
            raise UsageError()
        if self.request.source is None:
            if self.source_budget is not None:
                raise ValueError("Source accounting is not applicable")
        elif self.source_budget is None:
            object.__setattr__(
                self, "source_budget", SourceIOBudget(self.request.source.max_source_bytes),
            )
        elif self.source_budget.max_source_bytes != self.request.source.max_source_bytes:
            raise ValueError("Source budget does not match request")

    def require_native_verified(self) -> NoReturn:
        raise BackendUnavailable(stage=Stage.PREFLIGHT)


@dataclass(frozen=True)
class FileRow:
    path_raw: bytes
    size: int
    sha256: bytes

    def __post_init__(self) -> None:
        if (
            type(self.path_raw) is not bytes or not self.path_raw
            or type(self.size) is not int or not 0 <= self.size <= MAX_FILE_SIZE
            or type(self.sha256) is not bytes or len(self.sha256) != 32
        ):
            raise ValueError("Invalid file row")


@dataclass(frozen=True)
class ObservationRow:
    rid: int
    kind: ObjectKind
    path_raw: bytes
    observation: Observation
    seen_final: bool


@dataclass(frozen=True)
class CollisionRow:
    rid: int
    kind: ObjectKind
    path_key: bytes
    path_raw: bytes


class RowIndex(Protocol):
    """Future disk-backed API. No implementation or verified tree in Stage 1."""

    def add_file(
        self, tree_id: TreeId, row: FileRow, path_key: bytes, observation: Observation | None
    ) -> None: ...
    def add_dir(
        self, tree_id: TreeId, path_raw: bytes, path_key: bytes, observation: Observation
    ) -> None: ...
    def validate_collisions(self, tree_id: TreeId) -> None: ...
    def ordered_observation_rows(self, tree_id: TreeId) -> Iterator[ObservationRow]: ...
    def ordered_file_rows(self, tree_id: TreeId) -> Iterator[FileRow]: ...
    def ordered_collision_rows(self, tree_id: TreeId) -> Iterator[CollisionRow]: ...
    def lookup_observation(self, tree_id: TreeId, path_raw: bytes) -> ObservationRow | None: ...
    def mark_final_seen(self, rid: int) -> None: ...


def execute(context: OperationContext) -> NoReturn:
    """The only Stage 1 execution entry point. No backend I/O is reachable."""
    context.require_native_verified()


class ResultStatus(StrEnum):
    OK = "ok"
    DIFFERENCES = "differences"
    ERROR = "error"


@dataclass(frozen=True, slots=True)
class ErrorSnapshot:
    """Immutable report evidence; never retain the mutable exception object."""

    kind: ErrorKind
    stage: Stage
    platform_code: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.kind, ErrorKind) or not isinstance(self.stage, Stage):
            raise ValueError("Invalid error evidence")
        if self.platform_code is not None and (
            type(self.platform_code) is not int or not -(1 << 31) <= self.platform_code < (1 << 32)
        ):
            raise ValueError("Invalid platform error code")

    @classmethod
    def from_error(cls, error: IntegrityError) -> "ErrorSnapshot":
        if not isinstance(error, IntegrityError):
            raise ValueError("Invalid error evidence")
        return cls(error.kind, error.stage, error.platform_code)

    @property
    def exit_code(self) -> ExitCode:
        return self.kind.exit_code

    def as_report_error(self) -> dict[str, str | int]:
        # Reuse the fixed, safe message table in errors.py.
        return IntegrityError(
            kind=self.kind, stage=self.stage, platform_code=self.platform_code,
        ).as_report_error()


@dataclass(frozen=True)
class Outcome:
    exit_code: ExitCode
    error: IntegrityError | ErrorSnapshot | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.exit_code, ExitCode) or self.exit_code == ExitCode.USAGE:
            raise ValueError("Invalid structured result code")
        if self.exit_code in (ExitCode.OK, ExitCode.DIFFERENCES):
            if self.error is not None:
                raise ValueError("Successful result cannot contain an error")
        else:
            snapshot = self.error
            if isinstance(snapshot, IntegrityError):
                snapshot = ErrorSnapshot.from_error(snapshot)
            if type(snapshot) is not ErrorSnapshot or snapshot.exit_code != self.exit_code:
                raise ValueError("Error and exit code disagree")
            object.__setattr__(self, "error", snapshot)

    @classmethod
    def from_error(cls, error: IntegrityError) -> "Outcome":
        snapshot = ErrorSnapshot.from_error(error)
        return cls(snapshot.exit_code, snapshot)

    @property
    def status(self) -> ResultStatus:
        if self.exit_code == ExitCode.OK:
            return ResultStatus.OK
        if self.exit_code == ExitCode.DIFFERENCES:
            return ResultStatus.DIFFERENCES
        return ResultStatus.ERROR

    def fields(self) -> dict:
        fields = {"status": self.status.value, "exit_code": int(self.exit_code)}
        if self.error is not None:
            fields["error"] = self.error.as_report_error()
        return fields


class MainFileData(StrEnum):
    CHECKED = "checked"
    NOT_OBSERVED = "not_observed"
    INCOMPLETE = "incomplete"


class ADSScope(StrEnum):
    CHECKED_ABSENT = "checked_absent"
    NOT_APPLICABLE = "not_applicable"
    NOT_OBSERVED = "not_observed"


class HardLinkScope(StrEnum):
    REJECTED_BY_SOURCE_POLICY = "rejected_by_source_policy"
    NOT_OBSERVED = "not_observed"


@dataclass(frozen=True)
class Coverage:
    main_file_data: MainFileData = MainFileData.NOT_OBSERVED
    ads: ADSScope = ADSScope.NOT_OBSERVED
    hard_links: HardLinkScope = HardLinkScope.NOT_OBSERVED

    def __post_init__(self) -> None:
        if (
            not isinstance(self.main_file_data, MainFileData)
            or not isinstance(self.ads, ADSScope)
            or not isinstance(self.hard_links, HardLinkScope)
        ):
            raise ValueError("Invalid coverage contract")

    def as_dict(self) -> dict:
        return {
            "profile": COVERAGE_PROFILE,
            "main_file_data": self.main_file_data.value,
            "empty_directories": "not_manifested",
            "ads": self.ads.value,
            "acl_permissions": "not_manifested",
            "ownership_timestamps": "not_manifested",
            "hard_links": self.hard_links.value,
        }


class SourceStability(StrEnum):
    NOT_OBSERVED = "not_observed"
    OBSERVED_STABLE = "observed_stable"
    UNSTABLE = "unstable"


class ReadonlyObservation(StrEnum):
    NOT_OBSERVED = "not_observed"
    READ_ONLY = "read_only"
    WRITABLE = "writable"


@dataclass(frozen=True)
class SourceReport:
    source: SourceContract
    budget: SourceIOBudget
    stability: SourceStability = SourceStability.NOT_OBSERVED
    readonly_observation: ReadonlyObservation = ReadonlyObservation.NOT_OBSERVED

    def __post_init__(self) -> None:
        if (
            type(self.source) is not SourceContract
            or type(self.budget) is not SourceIOBudget
            or not isinstance(self.stability, SourceStability)
            or not isinstance(self.readonly_observation, ReadonlyObservation)
        ):
            raise ValueError("Invalid source report contract")
        if self.budget.max_source_bytes != self.source.max_source_bytes:
            raise ValueError("Source accounting does not match request")
        if self.source.mode == SourceMode.SEALED and self.readonly_observation != ReadonlyObservation.NOT_OBSERVED:
            raise ValueError("Readonly observation applies only to snapshot")

    def as_dict(self) -> dict:
        result = {
            "id": self.source.source_id,
            "mode": self.source.mode.value,
            "assurance": "caller_asserted",
            "stability": self.stability.value,
            "io_budget": self.budget.as_dict(),
        }
        if self.source.mode == SourceMode.SNAPSHOT:
            result["readonly_observation"] = self.readonly_observation.value
        return result


class ManifestTrustStatus(StrEnum):
    MATCHED = "matched"
    UNCHECKED = "unchecked"
    CREATED = "created"


@dataclass(frozen=True)
class ManifestDetails:
    files: int
    total_bytes: int
    sha256: str
    trust_status: ManifestTrustStatus

    def __post_init__(self) -> None:
        if (
            type(self.files) is not int or not 0 <= self.files <= RC1_LIMITS.max_manifest_records
            or type(self.total_bytes) is not int or not 0 <= self.total_bytes <= self.files * MAX_FILE_SIZE
            or not is_canonical_digest(self.sha256)
            or not isinstance(self.trust_status, ManifestTrustStatus)
        ):
            raise ValueError("Invalid manifest detail contract")

    def as_dict(self) -> dict:
        return {
            "files": self.files,
            "bytes": self.total_bytes,
            "sha256": self.sha256,
            "trusted_sha256_verified": self.trust_status == ManifestTrustStatus.MATCHED,
            "trust": {"status": self.trust_status.value},
        }


@dataclass(frozen=True)
class TrustReport:
    mode: TrustMode | None
    all_expected_matched: bool | None

    def __post_init__(self) -> None:
        if self.mode is None:
            if self.all_expected_matched is not None:
                raise ValueError("Trust does not apply to a new manifest")
        elif not isinstance(self.mode, TrustMode) or type(self.all_expected_matched) is not bool:
            raise ValueError("Invalid trust report")

    def as_dict(self) -> dict:
        return {
            "mode": self.mode.value if self.mode is not None else None,
            "all_expected_matched": self.all_expected_matched,
        }


class DifferenceCounts(TypedDict):
    missing: int
    additional: int
    modified: int
    unchanged: int


class FileDigest(TypedDict):
    size: int
    sha256: str


class ModifiedFile(TypedDict):
    path: str
    expected: FileDigest
    actual: FileDigest


class Differences(TypedDict):
    counts: DifferenceCounts
    missing: list[str]
    additional: list[str]
    modified: list[ModifiedFile]


_DIFFERENCE_FIELDS = ("counts", "missing", "additional", "modified")
_COUNT_FIELDS = ("missing", "additional", "modified", "unchanged")


def _read_difference_list(value: object, count: int) -> list:
    if type(value) is not list or len(value) != count:
        raise ValueError("Difference counts disagree with rows")
    return value


def _snapshot_file_digest(value: object) -> Mapping[str, int | str]:
    if type(value) is not dict or len(value) != 2 or set(value) != {"size", "sha256"}:
        raise ValueError("Invalid modified file detail")
    size, digest = value["size"], value["sha256"]
    if (
        type(size) is not int or not 0 <= size <= MAX_FILE_SIZE
        or not is_canonical_digest(digest)
    ):
        raise ValueError("Invalid modified file detail")
    return MappingProxyType({"size": size, "sha256": digest})


def _snapshot_modified_file(value: object) -> Mapping[str, object]:
    if type(value) is not dict or len(value) != 3 or set(value) != {"path", "expected", "actual"}:
        raise ValueError("Invalid modified file shape")
    path = value["path"]
    if type(path) is not str:
        raise ValueError("Invalid difference path")
    expected = _snapshot_file_digest(value["expected"])
    actual = _snapshot_file_digest(value["actual"])
    if expected == actual:
        raise ValueError("Modified entry has equal file details")
    return MappingProxyType({"path": path, "expected": expected, "actual": actual})


def _validate_ordered_paths(paths: Iterable[str]) -> None:
    previous = None
    for path in paths:
        if type(path) is not str:
            raise ValueError("Invalid difference path")
        try:
            split_path(path)
        except UnsafePath as exc:
            raise ValueError("Invalid difference path") from exc
        if previous is not None and path <= previous:
            raise ValueError("Difference paths must be unique and ordered")
        previous = path


@dataclass(frozen=True, slots=True, init=False)
class DifferenceSnapshot(Mapping[str, object]):
    """Detached, immutable Stage 1A in-memory contract fixture.

    Copy the wire input once, using tuples and private read-only maps.
    Category exclusivity needs only three ordered iterators, never a set of
    all paths. The eventual large-report producer must use its validated
    streaming rows instead of constructing a complete in-memory fixture.
    """

    counts: Mapping[str, int]
    missing: tuple[str, ...]
    additional: tuple[str, ...]
    modified: tuple[Mapping[str, object], ...]

    def __init__(self, value: Differences) -> None:
        if type(value) is not dict or len(value) != 4 or set(value) != set(_DIFFERENCE_FIELDS):
            raise ValueError("Completed comparison requires differences")
        supplied_counts = value["counts"]
        if (
            type(supplied_counts) is not dict
            or len(supplied_counts) != 4 or set(supplied_counts) != set(_COUNT_FIELDS)
        ):
            raise ValueError("Invalid difference count shape")
        counts = {key: supplied_counts[key] for key in _COUNT_FIELDS}
        if any(type(n) is not int or not 0 <= n <= RC1_LIMITS.max_manifest_records for n in counts.values()):
            raise ValueError("Invalid difference count")
        matched = counts["modified"] + counts["unchanged"]
        if (
            counts["missing"] + matched > RC1_LIMITS.max_manifest_records
            or counts["additional"] + matched > RC1_LIMITS.source_files
        ):
            raise ValueError("File count exceeds limit")

        missing = tuple(_read_difference_list(value["missing"], counts["missing"]))
        additional = tuple(_read_difference_list(value["additional"], counts["additional"]))
        modified = tuple(
            _snapshot_modified_file(row)
            for row in _read_difference_list(value["modified"], counts["modified"])
        )
        for key, rows in (("missing", missing), ("additional", additional), ("modified", modified)):
            if len(rows) != counts[key]:
                raise ValueError("Difference counts disagree with rows")
        _validate_ordered_paths(missing)
        _validate_ordered_paths(additional)
        _validate_ordered_paths(row["path"] for row in modified)

        # All three streams are ordered by exact raw path spelling. A repeat
        # must be adjacent in the merge, so no additional path collection is
        # needed. Portable case/Unicode normalization is a separate policy.
        previous = None
        for path in merge(missing, additional, (row["path"] for row in modified)):
            if path == previous:
                raise ValueError("Difference categories must have disjoint raw paths")
            previous = path

        object.__setattr__(self, "counts", MappingProxyType(counts))
        object.__setattr__(self, "missing", missing)
        object.__setattr__(self, "additional", additional)
        object.__setattr__(self, "modified", modified)

    def __getitem__(self, key: str) -> object:
        if key not in _DIFFERENCE_FIELDS:
            raise KeyError(key)
        return getattr(self, key)

    def __iter__(self) -> Iterator[str]:
        return iter(_DIFFERENCE_FIELDS)

    def __len__(self) -> int:
        return len(_DIFFERENCE_FIELDS)

    def as_dict(self) -> Differences:
        """Return a detached wire tree for the small contract fixture only."""
        return {
            "counts": dict(self.counts),
            "missing": list(self.missing),
            "additional": list(self.additional),
            "modified": [
                {"path": row["path"], "expected": dict(row["expected"]), "actual": dict(row["actual"])}
                for row in self.modified
            ],
        }


_OBSERVED_DURABILITY = (
    Durability.FILE_AND_DIRECTORY_FLUSHED,
    Durability.FILE_FLUSHED_NAMESPACE_UNCONFIRMED,
)


@dataclass(frozen=True)
class ManifestPublication:
    state: ManifestState
    sha256: str | None = None
    durability: Durability = Durability.NOT_APPLICABLE

    def __post_init__(self) -> None:
        if not isinstance(self.state, ManifestState) or not isinstance(self.durability, Durability):
            raise ValueError("Invalid manifest publication contract")
        if self.state == ManifestState.PUBLISHED:
            if not is_canonical_digest(self.sha256) or self.durability not in _OBSERVED_DURABILITY:
                raise ValueError("Published manifest requires verified digest and durability")
        elif self.state == ManifestState.UNCERTAIN:
            if self.sha256 is not None or self.durability != Durability.UNCERTAIN:
                raise ValueError("Uncertain manifest cannot assert publication evidence")
        elif self.state not in (ManifestState.NOT_APPLICABLE, ManifestState.NOT_PUBLISHED):
            raise ValueError("Invalid manifest publication state")
        elif self.sha256 is not None or self.durability != Durability.NOT_APPLICABLE:
            raise ValueError("Unpublished manifest cannot assert publication evidence")


@dataclass(frozen=True)
class ReportIntent:
    requested: bool
    durability_policy: Durability

    def __post_init__(self) -> None:
        if type(self.requested) is not bool or not isinstance(self.durability_policy, Durability):
            raise ValueError("Invalid report intent")
        allowed = _OBSERVED_DURABILITY if self.requested else (Durability.NOT_APPLICABLE,)
        if self.durability_policy not in allowed:
            raise ValueError("Invalid report durability policy")

    def as_dict(self) -> dict:
        return {
            "report_requested": self.requested,
            "report_intent": "publish" if self.requested else "none",
            "report_durability_policy": self.durability_policy.value,
        }


@dataclass(frozen=True)
class ReportPublication:
    state: ReportState
    durability_observed: Durability = Durability.NOT_APPLICABLE
    sha256: str | None = None
    byte_count: int | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.state, ReportState) or not isinstance(self.durability_observed, Durability):
            raise ValueError("Invalid report publication state")
        if self.state == ReportState.PUBLISHED:
            if (
                not is_canonical_digest(self.sha256)
                or type(self.byte_count) is not int
                or not 1 <= self.byte_count <= RC1_LIMITS.max_report_bytes
                or self.durability_observed not in _OBSERVED_DURABILITY
            ):
                raise ValueError("Published report requires observed evidence")
        else:
            expected = Durability.UNCERTAIN if self.state == ReportState.UNCERTAIN else Durability.NOT_APPLICABLE
            if self.sha256 is not None or self.byte_count is not None or self.durability_observed != expected:
                raise ValueError("No verified publication evidence")

    def as_dict(self) -> dict:
        no_failure = self.state in (ReportState.NOT_REQUESTED, ReportState.PUBLISHED)
        return {
            "report_state": self.state.value,
            "report_durability_observed": self.durability_observed.value,
            "report_failure": None if no_failure else self.state.value,
            "report_sha256": self.sha256,
            "report_bytes": self.byte_count,
        }


class RecoveryFields(TypedDict):
    run_under_recovery_id: str
    observed_stage: Literal[
        "INTENT", "PREPARED", "MANIFEST_PUBLISHED", "REPORT_PUBLISHED",
        "COMPLETE", "ERROR", "INDETERMINATE", "UNKNOWN",
    ]
    recovery_action: Literal["inspect", "cleanup_temporary"]


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _utc_datetime(value: datetime) -> datetime:
    if type(value) is not datetime or value.utcoffset() is None:
        raise ValueError("Timezone-aware timestamp required")
    # Detach from any caller-owned, possibly mutable tzinfo.
    return value.astimezone(timezone.utc)


def _utc_text(value: datetime) -> str:
    return _utc_datetime(value).isoformat(timespec="microseconds").replace("+00:00", "Z")


@dataclass(frozen=True)
class ResultDocument:
    """Wire contract only. Actual completed evidence is produced by later stages."""

    identity: OperationIdentity
    outcome: Outcome
    started_at: datetime
    result_at: datetime
    publication: ManifestPublication
    report_intent: ReportIntent
    coverage: Coverage = field(default_factory=Coverage)
    source: SourceReport | None = None
    manifest: ManifestDetails | None = None
    left: ManifestDetails | None = None
    right: ManifestDetails | None = None
    trust: TrustReport | None = None
    differences: Differences | DifferenceSnapshot | None = None
    recovery: RecoveryFields | Mapping[str, str] | None = None

    def __post_init__(self) -> None:
        if (
            type(self.identity) is not OperationIdentity
            or type(self.outcome) is not Outcome
            or type(self.publication) is not ManifestPublication
            or type(self.report_intent) is not ReportIntent
            or type(self.coverage) is not Coverage
        ):
            raise ValueError("Invalid result document header")
        for detail, expected_type in (
            (self.source, SourceReport), (self.manifest, ManifestDetails),
            (self.left, ManifestDetails), (self.right, ManifestDetails), (self.trust, TrustReport),
        ):
            if detail is not None and type(detail) is not expected_type:
                raise ValueError("Invalid result document details")
        object.__setattr__(self, "started_at", _utc_datetime(self.started_at))
        object.__setattr__(self, "result_at", _utc_datetime(self.result_at))
        command = self.identity.command
        if command == Command.CREATE:
            if self.publication.state == ManifestState.NOT_APPLICABLE:
                raise ValueError("Create requires a manifest publication state")
        elif self.publication.state != ManifestState.NOT_APPLICABLE:
            raise ValueError("Command does not publish a manifest")
        if not command.has_source and (self.source is not None or self.coverage != Coverage()):
            raise ValueError("Command has no source coverage")
        if command == Command.RECOVER and self.report_intent.requested:
            raise ValueError("Recovery does not publish a report")
        if self.recovery is not None:
            self._validate_recovery_fields()
        if self.outcome.status == ResultStatus.ERROR:
            if self.differences is not None:
                raise ValueError("An error cannot claim completed differences")
            return
        self._validate_completed_result()

    def _validate_completed_result(self) -> None:
        command = self.identity.command
        if command.has_source:
            if (
                self.source is None or self.source.stability != SourceStability.OBSERVED_STABLE
                or not self.source.budget.accounting_complete
                or self.coverage.main_file_data != MainFileData.CHECKED
                or self.coverage.ads not in (ADSScope.CHECKED_ABSENT, ADSScope.NOT_APPLICABLE)
                or self.coverage.hard_links != HardLinkScope.REJECTED_BY_SOURCE_POLICY
                or (self.source.source.mode == SourceMode.SNAPSHOT
                    and self.source.readonly_observation != ReadonlyObservation.READ_ONLY)
            ):
                raise ValueError("Completed source result requires all observed source evidence")
        elif self.coverage != Coverage():
            raise ValueError("Document-only result cannot claim source coverage")
        if command == Command.RECOVER:
            if self.recovery is None or any(
                item is not None for item in (self.manifest, self.left, self.right, self.trust, self.differences)
            ):
                raise ValueError("Invalid recovery result")
            if self.outcome.exit_code != ExitCode.OK:
                raise ValueError("Recovery is not a content comparison")
            return
        if self.recovery is not None:
            raise ValueError("Unexpected recovery fields")
        if command == Command.COMPARE:
            if self.manifest is not None or self.left is None or self.right is None:
                raise ValueError("Compare requires two manifest details")
            input_details = (self.left, self.right)
        else:
            if self.manifest is None or self.left is not None or self.right is not None:
                raise ValueError("Command requires one manifest detail")
            input_details = (self.manifest,)
        if command == Command.CREATE:
            if (
                self.publication.state != ManifestState.PUBLISHED
                or self.publication.sha256 != self.manifest.sha256
                or self.manifest.trust_status != ManifestTrustStatus.CREATED
                or self.trust != TrustReport(None, None)
            ):
                raise ValueError("Invalid created manifest result")
        else:
            if self.trust is None or self.trust.mode is None:
                raise ValueError("Completed input result requires trust policy")
            if any(item.trust_status == ManifestTrustStatus.CREATED for item in input_details):
                raise ValueError("Input details cannot have created trust")
            matched = all(item.trust_status == ManifestTrustStatus.MATCHED for item in input_details)
            if self.trust.all_expected_matched != matched or (self.trust.mode == TrustMode.REQUIRED and not matched):
                raise ValueError("Trust result is inconsistent")
        if command in (Command.VERIFY, Command.COMPARE):
            if type(self.differences) is not DifferenceSnapshot:
                object.__setattr__(self, "differences", DifferenceSnapshot(self.differences))
            self._validate_difference_counts(input_details)
        elif self.differences is not None or self.outcome.exit_code != ExitCode.OK:
            raise ValueError("Command does not report file differences")
        # A completed create enumerates precisely the created manifest bytes.
        # Verify/compare with no file differences must agree in aggregate
        # size. Code 1 may legitimately have unequal or equal byte totals.
        if self.outcome.exit_code == ExitCode.OK:
            if command in (Command.CREATE, Command.VERIFY):
                if self.manifest.total_bytes != self.source.budget.source_bytes_read:
                    raise ValueError("Manifest byte total disagrees with source accounting")
            elif command == Command.COMPARE and self.left.total_bytes != self.right.total_bytes:
                raise ValueError("Manifest byte totals disagree for unchanged comparison")

    def _validate_difference_counts(self, input_details: tuple[ManifestDetails, ...]) -> None:
        if type(self.differences) is not DifferenceSnapshot:
            raise ValueError("Completed comparison requires differences")
        counts = self.differences.counts
        matched_files = counts["modified"] + counts["unchanged"]
        if input_details[0].files != counts["missing"] + matched_files:
            raise ValueError("Expected file count disagrees")
        if len(input_details) == 2 and input_details[1].files != counts["additional"] + matched_files:
            raise ValueError("Actual file count disagrees")
        if counts["additional"] + matched_files > RC1_LIMITS.source_files:
            raise ValueError("Actual file count exceeds limit")
        different = any(counts[key] for key in ("missing", "additional", "modified"))
        if different != (self.outcome.exit_code == ExitCode.DIFFERENCES):
            raise ValueError("Difference counts disagree with exit code")

    def _validate_recovery_fields(self) -> None:
        if (
            self.identity.command != Command.RECOVER
            or type(self.recovery) not in (dict, MappingProxyType)
            or len(self.recovery) != 3
            or set(self.recovery) != {"run_under_recovery_id", "observed_stage", "recovery_action"}
        ):
            raise ValueError("Invalid recovery result fields")
        fields = {key: self.recovery[key] for key in (
            "run_under_recovery_id", "observed_stage", "recovery_action",
        )}
        if any(type(value) is not str for value in fields.values()):
            raise ValueError("Invalid recovery result fields")
        canonical_operation_id(fields["run_under_recovery_id"])
        if fields["run_under_recovery_id"] == self.identity.operation_id:
            raise ValueError("Recovery requires a distinct operation identifier")
        if fields["observed_stage"] not in (
            "INTENT", "PREPARED", "MANIFEST_PUBLISHED", "REPORT_PUBLISHED",
            "COMPLETE", "ERROR", "INDETERMINATE", "UNKNOWN",
        ) or fields["recovery_action"] not in ("inspect", "cleanup_temporary"):
            raise ValueError("Invalid recovery evidence or action")
        object.__setattr__(self, "recovery", MappingProxyType(fields))

    def as_dict(self) -> dict:
        result = {
            "schema": REPORT_SCHEMA,
            "operation_id": self.identity.operation_id,
            "command": self.identity.command.value,
            **self.outcome.fields(),
            "started_at": _utc_text(self.started_at),
            "result_at": _utc_text(self.result_at),
            "coverage": self.coverage.as_dict(),
            "publication": {
                "manifest": self.publication.state.value,
                "manifest_sha256": self.publication.sha256,
                "manifest_durability": self.publication.durability.value,
                **self.report_intent.as_dict(),
            },
        }
        for name in ("source", "manifest", "left", "right", "trust"):
            value = getattr(self, name)
            if value is not None:
                result[name] = value.as_dict()
        if self.differences is not None:
            result["differences"] = self.differences.as_dict()
        if self.recovery is not None:
            result.update(self.recovery)
        return result


@dataclass(frozen=True)
class CompletionEvent:
    result: ResultDocument
    outcome: Outcome
    publication: ReportPublication
    stdout_delivery: StdoutDelivery
    observed_manifest_state: ManifestState | None = None

    def __post_init__(self) -> None:
        if (
            type(self.result) is not ResultDocument
            or type(self.outcome) is not Outcome
            or type(self.publication) is not ReportPublication
            or not isinstance(self.stdout_delivery, StdoutDelivery)
            or (self.observed_manifest_state is not None and not isinstance(self.observed_manifest_state, ManifestState))
        ):
            raise ValueError("Invalid completion contract")
        requested = self.result.report_intent.requested
        if requested == (self.publication.state == ReportState.NOT_REQUESTED):
            raise ValueError("Report state disagrees with request")
        manifest_state = self.observed_manifest_state
        if manifest_state is not None and manifest_state != self.result.publication.state:
            if (
                self.outcome.status != ResultStatus.ERROR
                or self.result.identity.command != Command.CREATE
                or manifest_state != ManifestState.UNCERTAIN
            ):
                raise ValueError("Invalid change in observed manifest state")
        if self.outcome.exit_code != self.result.outcome.exit_code and self.outcome.exit_code not in (
            ExitCode.OPERATION_ERROR, ExitCode.INTERRUPTED,
        ):
            raise ValueError("Invalid late exit-code transition")
        if self.stdout_delivery == StdoutDelivery.FAILED and self.outcome.exit_code != ExitCode.OPERATION_ERROR:
            raise ValueError("Delivery failure requires operation error")
        if self.outcome.status != ResultStatus.ERROR:
            if (
                self.outcome.exit_code != self.result.outcome.exit_code
                or self.stdout_delivery != StdoutDelivery.COMPLETE_LOCAL
                or (requested and (
                    self.publication.state != ReportState.PUBLISHED
                    or self.publication.durability_observed != self.result.report_intent.durability_policy
                ))
            ):
                raise ValueError("Completion cannot claim success without observed delivery and publication")

    def as_dict(self) -> dict:
        return {
            "schema": COMPLETION_SCHEMA,
            "event": "command_completed",
            "operation_id": self.result.identity.operation_id,
            "command": self.result.identity.command.value,
            **self.outcome.fields(),
            "result_status": self.result.outcome.status.value,
            "result_exit_code": int(self.result.outcome.exit_code),
            "publication": {
                "manifest_state": (self.observed_manifest_state or self.result.publication.state).value,
                **self.publication.as_dict(),
            },
            "stdout_delivery": self.stdout_delivery.value,
        }


def load_manifest(path, expected_sha256=None) -> NoReturn:
    """Legacy internal filesystem entry point is disabled in this candidate."""
    raise BackendUnavailable(stage=Stage.PREFLIGHT)


def manifest_details(entries: list[Entry], data: bytes, trusted: bool = False) -> dict:
    """Legacy pure fixture helper; not used by the Stage 1 CLI."""
    return {
        "files": len(entries),
        "bytes": sum(entry.size for entry in entries),
        "sha256": hashlib.sha256(data).hexdigest(),
        "trusted_sha256_verified": trusted,
    }


def create_document(entries: list[Entry]) -> tuple[bytes, dict]:
    """Legacy pure fixture helper; not a publication operation."""
    data = encode_manifest(entries)
    return data, manifest_details(entries, data)


def compare_entries(expected: list[Entry], actual: list[Entry]) -> dict:
    """Legacy in-memory fixture comparison; future index merge is unavailable."""
    left = {entry.path: entry for entry in expected}
    right = {entry.path: entry for entry in actual}
    missing = sorted(left.keys() - right.keys())
    additional = sorted(right.keys() - left.keys())
    modified = []
    unchanged = 0
    for path in sorted(left.keys() & right.keys()):
        if left[path] == right[path]:
            unchanged += 1
        else:
            modified.append({
                "path": path,
                "expected": {"size": left[path].size, "sha256": left[path].sha256},
                "actual": {"size": right[path].size, "sha256": right[path].sha256},
            })
    return {
        "counts": {"missing": len(missing), "additional": len(additional),
                   "modified": len(modified), "unchanged": unchanged},
        "missing": missing,
        "additional": additional,
        "modified": modified,
    }
