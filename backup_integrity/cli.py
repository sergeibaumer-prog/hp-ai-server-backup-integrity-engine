"""Stage 1 CLI validation and bounded error delivery, without backend I/O."""

import argparse
import os
import sys
from pathlib import PurePath
from typing import BinaryIO

from .engine import (
    CompletionEvent, ManifestPublication, OperationContext, OperationIdentity,
    OperationRequest, Outcome, ReportIntent, ReportPublication, ResultDocument,
    SourceReport, TrustPolicy, canonical_operation_id, execute,
    new_operation_id, utc_now, validate_path_argument, validate_publication_name,
)
from .errors import BackendUnavailable, ErrorKind, ExitCode, IntegrityError, Stage, UnsafePath, UsageError
from .fs_types import (
    Command, Durability, MAX_FILE_SIZE, RC1_LIMITS, ManifestState,
    ReportState, SourceContract, SourceMode, StdoutDelivery, TrustMode,
)
from .manifest import canonical_json


class _SafeParser(argparse.ArgumentParser):
    def error(self, message: str) -> None:
        # argparse's default diagnostics may echo untrusted path/digest values.
        raise UsageError()


class _StoreOnce(argparse.Action):
    def __call__(self, parser, namespace, values, option_string=None) -> None:
        if getattr(namespace, self.dest, None) is not None:
            raise UsageError()
        setattr(namespace, self.dest, True if self.nargs == 0 else values)


def parse_source_bytes(value: str) -> int:
    if (
        type(value) is not str or not value or len(value) > RC1_LIMITS.json_token_bytes
        or not value.isascii() or not value.isdecimal()
    ):
        raise UsageError()
    digits = value.lstrip("0") or "0"
    if len(digits) > 19:
        raise UsageError()
    number = int(digits)
    if number > MAX_FILE_SIZE:
        raise UsageError()
    return number


def _parser() -> argparse.ArgumentParser:
    parser = _SafeParser(prog="backup-integrity", allow_abbrev=False)
    commands = parser.add_subparsers(dest="command", required=True)
    create = commands.add_parser("create", allow_abbrev=False, help="Create a new manifest generation")
    create.add_argument("root")
    create.add_argument("manifest")
    verify = commands.add_parser("verify", allow_abbrev=False, help="Verify a sealed source or snapshot")
    verify.add_argument("root")
    verify.add_argument("manifest")
    verify.add_argument("--expected-sha256", action=_StoreOnce)
    compare = commands.add_parser("compare", allow_abbrev=False, help="Compare two manifests")
    compare.add_argument("left")
    compare.add_argument("right")
    compare.add_argument("--expected-left-sha256", action=_StoreOnce)
    compare.add_argument("--expected-right-sha256", action=_StoreOnce)
    summary = commands.add_parser("summary", allow_abbrev=False, help="Validate and summarize a manifest")
    summary.add_argument("manifest")
    summary.add_argument("--expected-sha256", action=_StoreOnce)
    recover = commands.add_parser("recover", allow_abbrev=False, help="Inspect a prior operation")
    recover.add_argument("run_id")
    recover.add_argument("--cleanup-temporary", action=_StoreOnce, nargs=0)

    for subcommand in (create, verify, compare, summary, recover):
        subcommand.add_argument("--state-dir", required=True, action=_StoreOnce)
    for subcommand in (create, verify, compare, summary):
        subcommand.add_argument("--operation-id", action=_StoreOnce)
        subcommand.add_argument("--report", action=_StoreOnce)
        subcommand.add_argument("--require-durable", action=_StoreOnce, nargs=0)
    for subcommand in (create, verify):
        subcommand.add_argument("--source-mode", choices=list(SourceMode), required=True, action=_StoreOnce)
        subcommand.add_argument("--source-id", required=True, action=_StoreOnce)
        subcommand.add_argument("--max-source-bytes", type=parse_source_bytes, required=True, action=_StoreOnce)
    for subcommand in (verify, compare, summary):
        subcommand.add_argument("--trust-mode", choices=list(TrustMode), action=_StoreOnce)
    # RC1: user replacement options are deliberately absent.
    return parser


def _identity(args: argparse.Namespace) -> OperationIdentity:
    supplied = getattr(args, "operation_id", None)
    operation_id = canonical_operation_id(supplied) if supplied is not None else new_operation_id()
    return OperationIdentity(Command(args.command), operation_id)


def _output_name(value: str, state_dir: str) -> str:
    """Accept a simple STATE child or a path with exactly that lexical parent.

    No physical equivalence, alias or permission is inferred from this check.
    """
    validate_path_argument(value)
    validate_path_argument(state_dir)
    candidate = PurePath(value)
    name = candidate.name
    validate_publication_name(name)
    if value == name:
        return name
    if (
        value.endswith(("/", "\\"))
        or ".." in candidate.parts
        or candidate.parent != PurePath(state_dir)
    ):
        raise UnsafePath(stage=Stage.ARGUMENTS)
    return name


def _request(args: argparse.Namespace, identity: OperationIdentity) -> OperationRequest:
    command = identity.command
    require_durable = bool(getattr(args, "require_durable", False))
    report = getattr(args, "report", None)
    if require_durable and command != Command.CREATE and report is None:
        raise UsageError()
    source = None
    if command.has_source:
        source = SourceContract(
            args.root, SourceMode(args.source_mode), args.source_id, args.max_source_bytes,
        )
    inputs: tuple[str, ...] = ()
    trust = None
    manifest_name = None
    if command == Command.CREATE:
        manifest_name = _output_name(args.manifest, args.state_dir)
    elif command.input_count:
        if command == Command.COMPARE:
            inputs = (args.left, args.right)
            expected = (args.expected_left_sha256, args.expected_right_sha256)
        else:
            inputs = (args.manifest,)
            expected = (args.expected_sha256,)
        default = TrustMode.DIAGNOSTIC if command == Command.SUMMARY else TrustMode.REQUIRED
        trust = TrustPolicy(TrustMode(args.trust_mode) if args.trust_mode else default, expected)
    return OperationRequest(
        identity=identity,
        state_dir=args.state_dir,
        source=source,
        input_paths=inputs,
        manifest_name=manifest_name,
        report_name=_output_name(report, args.state_dir) if report is not None else None,
        trust=trust,
        require_durable=require_durable,
        recovery_run_id=getattr(args, "run_id", None),
        cleanup_temporary=bool(getattr(args, "cleanup_temporary", False)),
    )


def parse_request(argv: list[str] | None = None) -> OperationRequest:
    """Public internal parser contract; never opens source, STATE or manifests."""
    args = _parser().parse_args(argv)
    return _request(args, _identity(args))


def _report_intent(args: argparse.Namespace) -> ReportIntent:
    requested = getattr(args, "report", None) is not None
    if not requested:
        return ReportIntent(False, Durability.NOT_APPLICABLE)
    if os.name == "nt" and not getattr(args, "require_durable", False):
        return ReportIntent(True, Durability.FILE_FLUSHED_NAMESPACE_UNCONFIRMED)
    return ReportIntent(True, Durability.FILE_AND_DIRECTORY_FLUSHED)


def _emit(stream: BinaryIO, payload: bytes) -> None:
    if stream.write(payload) != len(payload):
        raise OSError("Incomplete stream write")
    stream.flush()


def _early_failure(stderr: BinaryIO, error: IntegrityError) -> int:
    """Before a valid invocation exists, usage may be plain safe text."""
    try:
        _emit(stderr, (str(error.as_report_error()["message"]) + "\n").encode("utf-8"))
    except (Exception, KeyboardInterrupt):
        return int(ExitCode.OPERATION_ERROR)
    return int(error.exit_code)


def _runtime_error(exc: BaseException, stage: Stage) -> IntegrityError:
    if isinstance(exc, KeyboardInterrupt):
        return IntegrityError(kind=ErrorKind.INTERRUPTED, stage=stage)
    if isinstance(exc, MemoryError):
        return IntegrityError(kind=ErrorKind.RESOURCE_LIMIT, stage=stage)
    numeric = getattr(exc, "winerror", None)
    if numeric is None:
        numeric = getattr(exc, "errno", None)
    if type(numeric) is not int or not -(1 << 31) <= numeric < (1 << 32):
        numeric = None
    return IntegrityError(kind=ErrorKind.OPERATION_FAILED, stage=stage, platform_code=numeric)


def _deliver(result: ResultDocument, stdout: BinaryIO, stderr: BinaryIO) -> int:
    final = result.outcome
    delivery = StdoutDelivery.NOT_ATTEMPTED
    try:
        payload = canonical_json(result.as_dict())
    except (Exception, KeyboardInterrupt) as exc:
        final = Outcome.from_error(_runtime_error(exc, Stage.RESULT))
    else:
        try:
            _emit(stdout, payload)
            delivery = StdoutDelivery.COMPLETE_LOCAL
        except (Exception, KeyboardInterrupt):
            final = Outcome.from_error(
                IntegrityError(kind=ErrorKind.STDOUT_DELIVERY_FAILED, stage=Stage.STDOUT),
            )
            delivery = StdoutDelivery.FAILED
    publication = ReportPublication(
        ReportState.NOT_ATTEMPTED if result.report_intent.requested else ReportState.NOT_REQUESTED,
    )
    try:
        event = CompletionEvent(result, final, publication, delivery)
        _emit(stderr, canonical_json(event.as_dict()))
    except (Exception, KeyboardInterrupt):
        return int(ExitCode.OPERATION_ERROR)
    return int(final.exit_code)


def main(
    argv: list[str] | None = None,
    *,
    stdout: BinaryIO | None = None,
    stderr: BinaryIO | None = None,
) -> int:
    stdout = sys.stdout.buffer if stdout is None else stdout
    stderr = sys.stderr.buffer if stderr is None else stderr
    try:
        started_at = utc_now()
        args = _parser().parse_args(argv)
        identity = _identity(args)
    except SystemExit as exc:
        # argparse help is text and uses code 0; it is not an operation.
        return int(exc.code)
    except IntegrityError as exc:
        return _early_failure(stderr, exc)
    except (Exception, KeyboardInterrupt) as exc:
        return _early_failure(stderr, _runtime_error(exc, Stage.ARGUMENTS))

    try:
        intent = _report_intent(args)
    except (Exception, KeyboardInterrupt) as exc:
        return _early_failure(stderr, _runtime_error(exc, Stage.ARGUMENTS))
    context = None
    try:
        request = _request(args, identity)
        context = OperationContext(request)
        if os.name == "nt" and request.require_durable:
            raise IntegrityError(kind=ErrorKind.DURABILITY_UNSUPPORTED, stage=Stage.PREFLIGHT)
        execute(context)
        # A placeholder returning instead of refusing must not create success.
        raise BackendUnavailable()
    except UsageError as exc:
        return _early_failure(stderr, exc)
    except IntegrityError as exc:
        outcome = Outcome.from_error(exc)
    except (Exception, KeyboardInterrupt) as exc:
        outcome = Outcome.from_error(_runtime_error(exc, Stage.PREFLIGHT))
    try:
        source = None
        if context is not None and context.request.source is not None:
            source = SourceReport(context.request.source, context.source_budget)
        result = ResultDocument(
            identity=identity,
            outcome=outcome,
            started_at=started_at,
            result_at=utc_now(),
            publication=ManifestPublication(
                ManifestState.NOT_PUBLISHED if identity.command == Command.CREATE else ManifestState.NOT_APPLICABLE,
            ),
            report_intent=intent,
            source=source,
        )
        return _deliver(result, stdout, stderr)
    except (Exception, KeyboardInterrupt) as exc:
        return _early_failure(stderr, _runtime_error(exc, Stage.RESULT))
