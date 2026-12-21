"""Internal journal transition contracts. No journal I/O or recovery actions."""

from dataclasses import dataclass, field
from enum import StrEnum
from typing import ClassVar

from .engine import OperationIdentity, validate_publication_name
from .errors import BackendUnavailable, ExitCode, Stage
from .fs_types import Command, Durability, ManifestState, PhysicalIdentity, RC1_LIMITS, ReportState
from .manifest import is_canonical_digest
from .paths import collision_key, validate_component

JOURNAL_SCHEMA = "backup-integrity/journal/v1.1"
JOURNAL_NAME = "intent.json"


class JournalPhase(StrEnum):
    INTENT = "INTENT"
    PREPARED = "PREPARED"
    MANIFEST_PUBLISHED = "MANIFEST_PUBLISHED"
    REPORT_PUBLISHED = "REPORT_PUBLISHED"
    COMPLETE = "COMPLETE"
    ERROR = "ERROR"
    INDETERMINATE = "INDETERMINATE"


class JournalArtifactRole(StrEnum):
    MANIFEST_STAGE = "manifest_stage"
    REPORT_STAGE = "report_stage"
    INPUT_SPOOL = "input_spool"
    DISPOSABLE_DB = "disposable_db"
    AUXILIARY = "auxiliary"

    @property
    def max_bytes(self) -> int:
        return {
            JournalArtifactRole.MANIFEST_STAGE: RC1_LIMITS.max_manifest_bytes,
            JournalArtifactRole.REPORT_STAGE: RC1_LIMITS.max_report_bytes,
            JournalArtifactRole.INPUT_SPOOL: RC1_LIMITS.max_manifest_bytes,
            JournalArtifactRole.DISPOSABLE_DB: RC1_LIMITS.page_size * RC1_LIMITS.max_page_count,
            JournalArtifactRole.AUXILIARY: RC1_LIMITS.auxiliary_bytes,
        }[self]


@dataclass(frozen=True)
class JournalArtifact:
    """Identity and expected bytes for a single owned temporary name."""

    role: JournalArtifactRole
    name: str
    identity: PhysicalIdentity
    byte_count: int
    sha256: str | None
    target_name: str | None = None

    def __post_init__(self) -> None:
        if type(self.name) is not str:
            raise ValueError("Invalid artifact name")
        validate_component(self.name)
        if (
            not isinstance(self.role, JournalArtifactRole)
            or not isinstance(self.identity, PhysicalIdentity)
            or type(self.byte_count) is not int or not 0 <= self.byte_count <= self.role.max_bytes
            or (self.sha256 is not None and not is_canonical_digest(self.sha256))
        ):
            raise ValueError("Invalid journal artifact record")
        if self.role in (JournalArtifactRole.MANIFEST_STAGE, JournalArtifactRole.REPORT_STAGE):
            if self.sha256 is None or self.byte_count == 0:
                raise ValueError("Prepared publication requires exact staged bytes")
            if self.target_name is not None:
                validate_publication_name(self.target_name)
            elif self.role == JournalArtifactRole.MANIFEST_STAGE:
                raise ValueError("Manifest stage requires a planned destination")
        elif self.target_name is not None:
            raise ValueError("Scratch artifact cannot have a publication target")


@dataclass(frozen=True)
class PublishedArtifact:
    """Observed final-name evidence for future read-only recovery."""

    name: str
    identity: PhysicalIdentity
    byte_count: int
    sha256: str
    durability: Durability

    def __post_init__(self) -> None:
        validate_publication_name(self.name)
        if (
            not isinstance(self.identity, PhysicalIdentity)
            or type(self.byte_count) is not int or not 1 <= self.byte_count <= RC1_LIMITS.max_report_bytes
            or not is_canonical_digest(self.sha256)
            or not isinstance(self.durability, Durability)
            or self.durability not in (
                Durability.FILE_AND_DIRECTORY_FLUSHED, Durability.FILE_FLUSHED_NAMESPACE_UNCONFIRMED,
            )
        ):
            raise ValueError("Invalid publication evidence")


@dataclass(frozen=True)
class JournalIntent:
    identity: OperationIdentity
    phase: JournalPhase
    report_requested: bool
    manifest_state: ManifestState
    report_state: ReportState
    artifacts: tuple[JournalArtifact, ...] = ()
    manifest_evidence: PublishedArtifact | None = None
    report_evidence: PublishedArtifact | None = None
    result_exit_code: ExitCode | None = None
    schema: ClassVar[str] = JOURNAL_SCHEMA

    def __post_init__(self) -> None:
        if self.identity.command == Command.RECOVER:
            raise ValueError("Recovery does not create its own publication intent")
        if (
            not isinstance(self.phase, JournalPhase)
            or not isinstance(self.manifest_state, ManifestState)
            or not isinstance(self.report_state, ReportState)
            or type(self.report_requested) is not bool
            or type(self.artifacts) is not tuple
            or len(self.artifacts) > RC1_LIMITS.run_file_count
        ):
            raise ValueError("Invalid journal intent")
        if any(not isinstance(item, JournalArtifact) for item in self.artifacts):
            raise ValueError("Invalid journal artifact record")
        names = [collision_key(item.name) for item in self.artifacts]
        if len(set(names)) != len(names) or collision_key(JOURNAL_NAME) in names:
            raise ValueError("Conflicting journal artifact names")
        if self.report_requested == (self.report_state == ReportState.NOT_REQUESTED):
            raise ValueError("Report state does not match intent")
        if (self.identity.command == Command.CREATE) == (self.manifest_state == ManifestState.NOT_APPLICABLE):
            raise ValueError("Manifest state does not match command")
        for evidence in (self.manifest_evidence, self.report_evidence):
            if evidence is not None and not isinstance(evidence, PublishedArtifact):
                raise ValueError("Invalid publication evidence type")
        if self.result_exit_code is not None and not isinstance(self.result_exit_code, ExitCode):
            raise ValueError("Invalid journal result code")
        if (self.manifest_state == ManifestState.PUBLISHED) != isinstance(self.manifest_evidence, PublishedArtifact):
            raise ValueError("Manifest state requires corresponding publication evidence")
        if (self.report_state == ReportState.PUBLISHED) != isinstance(self.report_evidence, PublishedArtifact):
            raise ValueError("Report state requires corresponding publication evidence")
        if self.manifest_evidence is not None and self.manifest_evidence.byte_count > RC1_LIMITS.max_manifest_bytes:
            raise ValueError("Manifest publication exceeds manifest limit")
        if self.manifest_evidence is not None and self.report_evidence is not None:
            if collision_key(self.manifest_evidence.name) == collision_key(self.report_evidence.name):
                raise ValueError("Manifest and report publication names conflict")
        if self.phase == JournalPhase.PREPARED:
            role = (JournalArtifactRole.MANIFEST_STAGE if self.identity.command == Command.CREATE
                    else JournalArtifactRole.REPORT_STAGE)
            if not any(
                item.role == role and (
                    role == JournalArtifactRole.MANIFEST_STAGE
                    or (item.target_name is not None) == self.report_requested
                )
                for item in self.artifacts
            ):
                raise ValueError("PREPARED requires staged document evidence")
        if self.phase == JournalPhase.MANIFEST_PUBLISHED and self.manifest_state != ManifestState.PUBLISHED:
            raise ValueError("Manifest publication has no evidence")
        if self.phase == JournalPhase.REPORT_PUBLISHED and self.report_state != ReportState.PUBLISHED:
            raise ValueError("Report publication has no evidence")
        if self.phase in (JournalPhase.INTENT, JournalPhase.PREPARED):
            if self.manifest_state not in (ManifestState.NOT_APPLICABLE, ManifestState.NOT_PUBLISHED):
                raise ValueError("Premature manifest publication")
            if self.report_state not in (ReportState.NOT_REQUESTED, ReportState.NOT_ATTEMPTED):
                raise ValueError("Premature report publication")
        if (
            self.phase == JournalPhase.REPORT_PUBLISHED
            and self.identity.command == Command.CREATE
            and self.manifest_state != ManifestState.PUBLISHED
        ):
            raise ValueError("Create must publish its manifest first")
        if self.phase == JournalPhase.COMPLETE:
            if self.identity.command == Command.CREATE and self.manifest_state != ManifestState.PUBLISHED:
                raise ValueError("Create cannot complete without a published manifest")
            if self.report_requested and self.report_state != ReportState.PUBLISHED:
                raise ValueError("Requested report has not been published")
            if self.result_exit_code not in (ExitCode.OK, ExitCode.DIFFERENCES):
                raise ValueError("Complete journal requires completed domain code")
            if self.result_exit_code == ExitCode.DIFFERENCES and self.identity.command not in (
                Command.VERIFY, Command.COMPARE,
            ):
                raise ValueError("Command cannot report differences")
        elif self.phase == JournalPhase.ERROR:
            if self.result_exit_code not in (ExitCode.INVALID_MANIFEST, ExitCode.OPERATION_ERROR, ExitCode.INTERRUPTED):
                raise ValueError("Error journal requires error code")
        elif self.phase == JournalPhase.INDETERMINATE:
            if self.result_exit_code not in (None, ExitCode.OPERATION_ERROR):
                raise ValueError("Indeterminate journal cannot claim completed result")
        elif self.result_exit_code is not None:
            raise ValueError("Nonterminal journal cannot claim a terminal result")


class JournalUpdate(StrEnum):
    CREATE_INTENT = "create_intent"
    ADVANCE = "advance"
    PREPARE_REPORT = "prepare_report"


class JournalWritePolicy(StrEnum):
    CREATE_ONLY = "create_only"
    REPLACE_CURRENT_INTENT = "replace_current_intent"


_ADVANCE = {
    JournalPhase.INTENT: {JournalPhase.PREPARED, JournalPhase.ERROR},
    JournalPhase.PREPARED: {
        JournalPhase.MANIFEST_PUBLISHED, JournalPhase.REPORT_PUBLISHED,
        JournalPhase.COMPLETE, JournalPhase.ERROR, JournalPhase.INDETERMINATE,
    },
    JournalPhase.MANIFEST_PUBLISHED: {
        JournalPhase.REPORT_PUBLISHED, JournalPhase.COMPLETE,
        JournalPhase.ERROR, JournalPhase.INDETERMINATE,
    },
    JournalPhase.REPORT_PUBLISHED: {
        JournalPhase.COMPLETE, JournalPhase.ERROR, JournalPhase.INDETERMINATE,
    },
}


@dataclass(frozen=True)
class JournalTransition:
    """A proposal for one own intent update, not a native authorization."""

    current: JournalIntent
    update: JournalUpdate
    previous_phase: JournalPhase | None = None
    previous_sha256: str | None = None
    previous_identity: PhysicalIdentity | None = None
    target_name: str = field(default=JOURNAL_NAME, init=False)

    @property
    def write_policy(self) -> JournalWritePolicy:
        if self.update == JournalUpdate.CREATE_INTENT:
            return JournalWritePolicy.CREATE_ONLY
        return JournalWritePolicy.REPLACE_CURRENT_INTENT

    def __post_init__(self) -> None:
        next_phase = self.current.phase
        if self.update == JournalUpdate.CREATE_INTENT:
            if (
                next_phase != JournalPhase.INTENT or self.previous_phase is not None
                or self.previous_sha256 is not None or self.previous_identity is not None
            ):
                raise ValueError("A new journal must start at INTENT")
            return
        if (
            not is_canonical_digest(self.previous_sha256)
            or not isinstance(self.previous_identity, PhysicalIdentity)
            or self.previous_phase is None
        ):
            raise ValueError("An intent update requires prior identity and digest")
        if self.update == JournalUpdate.PREPARE_REPORT:
            if (
                self.previous_phase != JournalPhase.MANIFEST_PUBLISHED
                or next_phase != JournalPhase.MANIFEST_PUBLISHED
                or not self.current.report_requested
                or not any(
                    item.role == JournalArtifactRole.REPORT_STAGE and item.target_name is not None
                    for item in self.current.artifacts
                )
            ):
                raise ValueError("Invalid staged report intent update")
            return
        if self.update != JournalUpdate.ADVANCE or next_phase not in _ADVANCE.get(self.previous_phase, ()):
            raise ValueError("Invalid journal transition")
        if self.current.identity.command == Command.CREATE:
            if self.previous_phase == JournalPhase.PREPARED and next_phase in (
                JournalPhase.REPORT_PUBLISHED, JournalPhase.COMPLETE,
            ):
                raise ValueError("Create must publish its manifest first")
        if self.current.report_requested and next_phase == JournalPhase.COMPLETE:
            if self.previous_phase != JournalPhase.REPORT_PUBLISHED:
                raise ValueError("Requested report must be published before completion")

    def commit(self) -> None:
        """Only a later verified native publisher may commit this transition."""
        raise BackendUnavailable(stage=Stage.JOURNAL)
