"""Small synthetic contract tests only. No native filesystem tests."""

import hashlib
import io
import json
import runpy
import unittest
from dataclasses import replace
from datetime import datetime, timezone
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from backup_integrity.cli import main, parse_request, parse_source_bytes
from backup_integrity.engine import (
    ADSScope, CompletionEvent, Coverage, HardLinkScope, MainFileData,
    ManifestDetails, ManifestPublication, ManifestTrustStatus,
    OperationContext, OperationIdentity, Outcome, ReadonlyObservation,
    ReportIntent, ReportPublication, ResultDocument, SourceReport,
    SourceStability, TrustPolicy, TrustReport, canonical_operation_id,
    execute, load_manifest,
)
from backup_integrity.errors import (
    BackendUnavailable, ErrorKind, ExitCode, IntegrityError, InvalidManifest,
    SourceAccountingIncomplete, SourceBudgetExceeded, Stage, UsageError,
)
from backup_integrity.fs_types import (
    Command, Durability, LinuxSecurityProfile, ManifestState, MAX_FILE_SIZE,
    ObjectKind, Observation, PhysicalIdentity, Platform, RC1_LIMITS,
    ReportState, SourceContract, SourceIOBudget, SourceMode, StdoutDelivery,
    TrustMode, WindowsObjectRole, WindowsSecurityProfile,
)
from backup_integrity.journal import (
    JOURNAL_NAME, JournalArtifact, JournalArtifactRole, JournalIntent,
    JournalPhase, JournalTransition, JournalUpdate, JournalWritePolicy, PublishedArtifact,
)
from backup_integrity.manifest import Entry, canonical_json, decode_manifest, encode_manifest, portable_path_key

OPERATION_ID = "c1be5c2f-ef31-46cf-a0b0-6c8e64a4ca14"
OTHER_ID = "b2489192-01e3-48fe-9f88-6db9404ba4e2"
DIGEST = "a" * 64
ZERO = "0" * 64
EMPTY_DIGEST = hashlib.sha256(b"").hexdigest()
NOW = datetime(2026, 12, 21, 12, 0, tzinfo=timezone.utc)
SOURCE_ARGS = [
    "--source-mode", "sealed", "--source-id", "test-gen-001", "--max-source-bytes", "0",
]
STATE_ARGS = ["--state-dir", "qa-state", "--operation-id", OPERATION_ID]


def command_args(command: str, *extra: str) -> list[str]:
    if command == "create":
        args = [command, "synthetic-root", "manifest.json", *SOURCE_ARGS, *STATE_ARGS]
    elif command == "verify":
        args = [command, "synthetic-root", "input.json", *SOURCE_ARGS, *STATE_ARGS,
                "--expected-sha256", DIGEST]
    elif command == "compare":
        args = [command, "left.json", "right.json", *STATE_ARGS,
                "--expected-left-sha256", DIGEST, "--expected-right-sha256", ZERO]
    elif command == "summary":
        args = [command, "input.json", *STATE_ARGS]
    elif command == "recover":
        args = [command, OTHER_ID, "--state-dir", "qa-state"]
    else:
        raise AssertionError("Unexpected test command")
    return [*args, *extra]


def invoke(argv):
    stdout = io.BytesIO()
    stderr = io.BytesIO()
    code = main(argv, stdout=stdout, stderr=stderr)
    return code, stdout.getvalue(), stderr.getvalue()


def decoded(argv):
    code, stdout, stderr = invoke(argv)
    return code, json.loads(stdout), json.loads(stderr)


def differences(missing=0, additional=0, modified=0, unchanged=1):
    return {
        "counts": {
            "missing": missing, "additional": additional, "modified": modified, "unchanged": unchanged,
        },
        "missing": ["missing.txt"] if missing else [],
        "additional": ["extra.txt"] if additional else [],
        "modified": [{
            "path": "different.txt", "expected": {"size": 0, "sha256": ZERO},
            "actual": {"size": 1, "sha256": DIGEST},
        }] if modified else [],
    }


def synthetic_verify(*, requested=False, differing=False):
    source_size = int(differing)
    source = SourceContract("synthetic-root", SourceMode.SEALED, "test-gen-001", source_size)
    return ResultDocument(
        OperationIdentity(Command.VERIFY, OPERATION_ID),
        Outcome(ExitCode.DIFFERENCES if differing else ExitCode.OK),
        NOW, NOW,
        ManifestPublication(ManifestState.NOT_APPLICABLE),
        ReportIntent(requested, Durability.FILE_AND_DIRECTORY_FLUSHED if requested else Durability.NOT_APPLICABLE),
        coverage=Coverage(MainFileData.CHECKED, ADSScope.NOT_APPLICABLE, HardLinkScope.REJECTED_BY_SOURCE_POLICY),
        source=SourceReport(source, SourceIOBudget(source_size, source_size), SourceStability.OBSERVED_STABLE),
        manifest=ManifestDetails(1, 0, DIGEST, ManifestTrustStatus.MATCHED),
        trust=TrustReport(TrustMode.REQUIRED, True),
        differences=differences(modified=int(differing), unchanged=int(not differing)),
    )


class RequestTests(unittest.TestCase):
    def test_create_request(self):
        request = parse_request(command_args("create", "--report", "qa-state/report.json"))
        self.assertEqual(request.command, Command.CREATE)
        self.assertEqual(request.operation_id, OPERATION_ID)
        self.assertEqual(request.state_dir, "qa-state")
        self.assertEqual(request.manifest_name, "manifest.json")
        self.assertEqual(request.report_name, "report.json")
        self.assertEqual(request.source.mode, SourceMode.SEALED)
        self.assertEqual(request.source.max_source_bytes, 0)
        self.assertIsNone(request.trust)

    def test_verify_and_compare_required_defaults(self):
        verify = parse_request(command_args("verify"))
        compare = parse_request(command_args("compare"))
        self.assertEqual(verify.trust, TrustPolicy(TrustMode.REQUIRED, (DIGEST,)))
        self.assertEqual(compare.trust, TrustPolicy(TrustMode.REQUIRED, (DIGEST, ZERO)))
        self.assertEqual(compare.input_paths, ("left.json", "right.json"))
        self.assertIsNone(compare.source)

    def test_summary_diagnostic_and_explicit_required(self):
        summary = parse_request(command_args("summary"))
        self.assertEqual(summary.trust, TrustPolicy(TrustMode.DIAGNOSTIC, (None,)))
        required = parse_request(command_args("summary", "--trust-mode", "required", "--expected-sha256", DIGEST))
        self.assertEqual(required.trust.mode, TrustMode.REQUIRED)

    def test_diagnostic_can_omit_or_supply_some_digests(self):
        request = parse_request([
            "compare", "left.json", "right.json", *STATE_ARGS, "--trust-mode", "diagnostic",
            "--expected-left-sha256", DIGEST.upper(),
        ])
        self.assertEqual(request.trust.expected, (DIGEST, None))

    def test_uuid_generation_and_recovery_identity(self):
        request = parse_request(["summary", "input.json", "--state-dir", "qa-state"])
        self.assertEqual(canonical_operation_id(request.operation_id), request.operation_id)
        recovered = parse_request(command_args("recover", "--cleanup-temporary"))
        self.assertNotEqual(recovered.operation_id, OTHER_ID)
        self.assertEqual(recovered.recovery_run_id, OTHER_ID)
        self.assertTrue(recovered.cleanup_temporary)
        self.assertFalse(parse_request(command_args("recover")).cleanup_temporary)

    def test_noncanonical_operation_and_recovery_ids_rejected(self):
        for value in (OPERATION_ID.upper(), OPERATION_ID.replace("-", ""), "{" + OPERATION_ID + "}",
                      "c1be5c2f-ef31-16cf-a0b0-6c8e64a4ca14", "not-a-uuid", "0" * 36):
            with self.subTest(value=value), self.assertRaises(UsageError):
                canonical_operation_id(value)
        self.assertEqual(invoke(["recover", "bad", "--state-dir", "qa-state"])[0], 2)

    def test_budget_numeric_boundary_and_invalid_spellings(self):
        for raw, expected in (("0", 0), ("001", 1), (str(MAX_FILE_SIZE), MAX_FILE_SIZE)):
            self.assertEqual(parse_source_bytes(raw), expected)
        for raw in ("", "-1", "+1", "1.0", "1e2", " 1", "1 ", "١", str(MAX_FILE_SIZE + 1), "9" * 100):
            with self.subTest(raw=raw), self.assertRaises(UsageError):
                parse_source_bytes(raw)

    def test_required_flags_and_invalid_combinations(self):
        cases = [
            ["create", "root", "manifest"],
            ["create", "root", "manifest", "--state-dir", "state", "--source-mode", "sealed",
             "--source-id", "gen"],
            command_args("compare", "--max-source-bytes", "1"),
            command_args("summary", "--source-mode", "sealed"),
            command_args("recover", "--report", "report.json"),
            command_args("verify", "--require-durable"),
            command_args("create", "--trust-mode", "diagnostic"),
            command_args("summary", "--state-dir", "second"),
            command_args("verify", "--operation-id", OTHER_ID),
            command_args("compare", "--expected-left-sha256", ZERO),
            command_args("summary", "--oper", OTHER_ID),
            command_args("create", "--cleanup-temporary"),
        ]
        for argv in cases:
            with self.subTest(argv=argv):
                code, out, err = invoke(argv)
                self.assertEqual(code, 2)
                self.assertEqual(out, b"")
                self.assertIn(b"Invalid command arguments", err)

    def test_user_replacement_disabled_before_backend(self):
        with patch("backup_integrity.cli.execute", side_effect=AssertionError("execution reached")):
            for args in (("--replace-manifest",), ("--expected-old-sha256", DIGEST),
                         ("--replace-manifest", "--expected-old-sha256", DIGEST)):
                self.assertEqual(invoke(command_args("create", *args))[0], 2)

    def test_invalid_source_id(self):
        for source_id in ("", " ", "bad\x00id", "long" * 33):
            with self.subTest(source_id=source_id), self.assertRaises(UsageError):
                SourceContract("synthetic-root", SourceMode.SEALED, source_id, 0)

    def test_destination_names_lexical_checks(self):
        for name in ("../outside.json", "different/report.json", "report.json/", "CON", "a:stream"):
            with self.subTest(name=name):
                code, report, completion = decoded(command_args("create", "--report", name))
                self.assertEqual(code, 4)
                self.assertEqual(report["error"]["kind"], "unsafe_path")
                self.assertEqual(completion["publication"]["report_state"], "not_attempted")
        code, report, _ = decoded(command_args("create", "--report", "MANIFEST.JSON"))
        self.assertEqual(code, 4)
        self.assertEqual(report["error"]["kind"], "destination_conflict")

    def test_reserved_state_names_and_lexical_input_conflict(self):
        for name in (".bie-lock", ".BIE-RUNS", ".bie-tmp-xyz"):
            code, result, _ = decoded(command_args("create", "--report", name))
            self.assertEqual(code, 4)
            self.assertEqual(result["error"]["kind"], "destination_conflict")
        code, result, _ = decoded([
            "summary", "qa-state/Input.json", *STATE_ARGS, "--report", "input.json",
        ])
        self.assertEqual(code, 4)
        self.assertEqual(result["error"]["kind"], "destination_conflict")


class TrustAndBudgetTests(unittest.TestCase):
    def test_missing_trust_returns_three_before_backend(self):
        cases = [
            ["verify", "synthetic-root", "input.json", *SOURCE_ARGS, *STATE_ARGS],
            ["compare", "left.json", "right.json", *STATE_ARGS, "--expected-left-sha256", DIGEST],
            command_args("summary", "--trust-mode", "required"),
        ]
        with patch("backup_integrity.cli.execute", side_effect=AssertionError("execution reached")):
            for argv in cases:
                code, result, event = decoded(argv)
                self.assertEqual(code, 3)
                self.assertEqual(result["error"]["kind"], "trusted_digest_missing")
                self.assertEqual(event["exit_code"], 3)

    def test_malformed_digest_diagnostic_is_still_error(self):
        for value in ("", "a" * 63, "g" * 64, "é" * 64, DIGEST + " "):
            with self.subTest(value=value):
                code, result, event = decoded(command_args("summary", "--expected-sha256", value))
                self.assertEqual(code, 3)
                self.assertEqual(result["error"]["kind"], "trusted_digest_invalid")
                self.assertEqual(event["result_exit_code"], 3)

    def test_budget_zero_and_exact_returned_bytes(self):
        zero = SourceIOBudget(0)
        self.assertEqual(zero.read_limit(0), 0)
        with self.assertRaises(SourceBudgetExceeded):
            zero.read_limit(1)
        budget = SourceIOBudget(10)
        self.assertEqual(budget.read_limit(10), 10)
        budget = budget.charge(requested=10, returned=3)
        self.assertEqual(budget.read_limit(7), 7)
        budget = budget.charge(requested=7, returned=7)
        self.assertEqual(budget.remaining, 0)
        self.assertEqual(budget.read_limit(0), 0)
        self.assertEqual(budget.as_dict(), {
            "max_source_bytes": "10", "source_bytes_read": "10", "accounting_complete": True,
        })

    def test_budget_chunk_bound_and_incomplete_accounting(self):
        budget = SourceIOBudget(MAX_FILE_SIZE)
        self.assertEqual(budget.read_limit(MAX_FILE_SIZE), 1024 * 1024)
        budget = budget.charge(requested=100, returned=2).incomplete()
        self.assertEqual(budget.source_bytes_read, 2)
        self.assertFalse(budget.as_dict()["accounting_complete"])
        self.assertEqual(budget.as_dict()["max_source_bytes"], str(MAX_FILE_SIZE))
        with self.assertRaises(SourceAccountingIncomplete):
            budget.read_limit(1)
        with self.assertRaises(SourceAccountingIncomplete):
            budget.charge(requested=1, returned=1)

    def test_invalid_budget_evidence(self):
        for maximum, read in ((-1, 0), (3, 4), (True, 0), (MAX_FILE_SIZE + 1, 0)):
            with self.assertRaises(ValueError):
                SourceIOBudget(maximum, read)
        with self.assertRaises(SourceAccountingIncomplete):
            SourceIOBudget(3).charge(requested=3, returned=4)
        with self.assertRaises(SourceAccountingIncomplete):
            SourceIOBudget(3).charge(requested=4, returned=1)


class FailClosedCLITests(unittest.TestCase):
    def test_all_commands_fail_closed_with_no_fs_access(self):
        # All paths are invented names; no fixtures or legacy backend imports.
        with patch("builtins.open", side_effect=AssertionError("open")), \
                patch("os.open", side_effect=AssertionError("os.open")), \
                patch("os.scandir", side_effect=AssertionError("scandir")), \
                patch("os.stat", side_effect=AssertionError("stat")):
            for command in ("create", "verify", "compare", "summary", "recover"):
                with self.subTest(command=command):
                    code, result, event = decoded(command_args(command))
                    self.assertEqual(code, 4)
                    self.assertEqual(result["schema"], "backup-integrity/report/v1.1")
                    self.assertEqual(event["schema"], "backup-integrity/completion/v1.1")
                    self.assertEqual(event["event"], "command_completed")
                    self.assertEqual(event["operation_id"], result["operation_id"])
                    self.assertEqual(event["command"], command)
                    self.assertEqual(result["error"]["kind"], "backend_unavailable")
                    self.assertEqual(event["exit_code"], 4)
                    self.assertEqual(event["result_exit_code"], 4)
                    self.assertEqual(event["stdout_delivery"], "complete_local")
                    self.assertEqual(event["publication"]["report_state"], "not_requested")
                    self.assertNotIn("differences", result)
                    self.assertNotIn("manifest", result)
                    self.assertEqual(result["coverage"]["main_file_data"], "not_observed")

    def test_requested_report_intent_and_no_self_certification(self):
        code, result, event = decoded(command_args("verify", "--report", "report.json"))
        self.assertEqual(code, 4)
        self.assertTrue(result["publication"]["report_requested"])
        self.assertEqual(result["publication"]["report_intent"], "publish")
        for field in ("report_failure", "report_state", "report_sha256", "report_bytes", "report_durability_observed"):
            self.assertNotIn(field, result["publication"])
        self.assertEqual(result["source"]["assurance"], "caller_asserted")
        self.assertEqual(result["source"]["stability"], "not_observed")
        self.assertEqual(result["source"]["io_budget"]["source_bytes_read"], "0")
        self.assertEqual(event["publication"]["report_state"], "not_attempted")
        self.assertEqual(event["publication"]["report_failure"], "not_attempted")
        self.assertIsNone(event["publication"]["report_sha256"])
        self.assertIsNone(event["publication"]["report_bytes"])

    def test_backend_return_is_not_success(self):
        with patch("backup_integrity.cli.execute", return_value=None):
            self.assertEqual(decoded(command_args("create"))[0], 4)

    def test_context_and_legacy_load_placeholder(self):
        context = OperationContext(parse_request(command_args("verify")))
        self.assertFalse(context.native_verified)
        self.assertIsNone(context.pinned_state)
        self.assertIsNone(context.state_lock)
        self.assertEqual(context.source_budget, SourceIOBudget(0))
        with self.assertRaises(BackendUnavailable):
            execute(context)
        with self.assertRaises(BackendUnavailable):
            load_manifest("invented-manifest.json")

    def test_exception_messages_are_not_exposed(self):
        unsafe = "FAKE_SECRET_AND_PATH"
        with patch("backup_integrity.cli.execute", side_effect=IntegrityError(unsafe)):
            code, out, err = invoke(command_args("summary"))
        self.assertEqual(code, 4)
        self.assertNotIn(unsafe.encode(), out + err)
        code, out, err = invoke(command_args("summary", "--unknown-" + unsafe))
        self.assertEqual(code, 2)
        self.assertNotIn(unsafe.encode(), out + err)

    def test_memory_error_and_controlled_interrupt(self):
        for failure, expected, kind in ((MemoryError(), 4, "resource_limit"),
                                        (KeyboardInterrupt(), 130, "interrupted")):
            with patch("backup_integrity.cli.execute", side_effect=failure):
                code, report, completion = decoded(command_args("summary"))
                self.assertEqual(code, expected)
                self.assertEqual(report["error"]["kind"], kind)
                self.assertEqual(completion["exit_code"], expected)

    def test_unexpected_error_is_safe_and_controlled(self):
        with patch("backup_integrity.cli.execute", side_effect=RuntimeError("PRIVATE_DIAGNOSTIC")):
            code, out, err = invoke(command_args("summary"))
        self.assertEqual(code, 4)
        self.assertEqual(json.loads(out)["error"]["kind"], "operation_failed")
        self.assertNotIn(b"PRIVATE_DIAGNOSTIC", out + err)

    def test_module_entry_point_raises_matching_system_exit(self):
        stdout, stderr = io.BytesIO(), io.BytesIO()
        with patch("sys.argv", ["backup_integrity", *command_args("summary")]), \
                patch("sys.stdout", SimpleNamespace(buffer=stdout)), \
                patch("sys.stderr", SimpleNamespace(buffer=stderr)):
            with self.assertRaises(SystemExit) as caught:
                runpy.run_module("backup_integrity", run_name="__main__")
        self.assertEqual(caught.exception.code, 4)
        self.assertEqual(json.loads(stdout.getvalue())["exit_code"], 4)
        self.assertEqual(json.loads(stderr.getvalue())["exit_code"], 4)

    def test_windows_required_durability_refusal_contract(self):
        with patch("backup_integrity.cli.os.name", "nt"):
            code, result, event = decoded(command_args("create", "--require-durable"))
        self.assertEqual(code, 4)
        self.assertEqual(result["error"]["kind"], "durability_unsupported")
        self.assertEqual(event["publication"]["manifest_state"], "not_published")

    def test_stdout_partial_or_flush_failure(self):
        class ShortWrite(io.BytesIO):
            def write(self, data):
                return super().write(data[:5])

        class FlushFailure(io.BytesIO):
            def flush(self):
                raise BrokenPipeError()

        for stdout in (ShortWrite(), FlushFailure()):
            stderr = io.BytesIO()
            code = main(command_args("summary"), stdout=stdout, stderr=stderr)
            self.assertEqual(code, 4)
            event = json.loads(stderr.getvalue())
            self.assertEqual(event["error"]["kind"], "stdout_delivery_failed")
            self.assertEqual(event["stdout_delivery"], "failed")

    def test_stderr_delivery_failure_changes_actual_return(self):
        class Broken(io.BytesIO):
            def write(self, data):
                raise BrokenPipeError()
        code = main(command_args("summary"), stdout=io.BytesIO(), stderr=Broken())
        self.assertEqual(code, 4)


class WireContractTests(unittest.TestCase):
    def test_positive_synthetic_verify_and_differences(self):
        for differing in (False, True):
            result = synthetic_verify(differing=differing)
            document = result.as_dict()
            expected = 1 if differing else 0
            self.assertEqual(document["exit_code"], expected)
            self.assertEqual(document["status"], "differences" if differing else "ok")
            event = CompletionEvent(
                result, result.outcome, ReportPublication(ReportState.NOT_REQUESTED), StdoutDelivery.COMPLETE_LOCAL,
            ).as_dict()
            self.assertEqual(event["exit_code"], expected)
            self.assertEqual(event["result_exit_code"], expected)
            self.assertEqual(event["publication"]["report_failure"], None)

    def test_synthetic_published_report_exact_digest_and_late_error(self):
        result = synthetic_verify(requested=True)
        payload = canonical_json(result.as_dict())
        publication = ReportPublication(
            ReportState.PUBLISHED, Durability.FILE_AND_DIRECTORY_FLUSHED,
            hashlib.sha256(payload).hexdigest(), len(payload),
        )
        completion = CompletionEvent(result, result.outcome, publication, StdoutDelivery.COMPLETE_LOCAL).as_dict()
        self.assertEqual(completion["publication"]["report_bytes"], len(payload))
        self.assertEqual(completion["publication"]["report_sha256"], hashlib.sha256(payload).hexdigest())
        late = Outcome.from_error(IntegrityError(kind=ErrorKind.STDOUT_DELIVERY_FAILED, stage=Stage.STDOUT))
        failed = CompletionEvent(result, late, publication, StdoutDelivery.FAILED).as_dict()
        self.assertEqual(failed["result_exit_code"], 0)
        self.assertEqual(failed["exit_code"], 4)
        self.assertEqual(result.as_dict()["exit_code"], 0)

    def test_synthetic_compare_and_diagnostic_summary(self):
        compare = ResultDocument(
            OperationIdentity(Command.COMPARE, OPERATION_ID), Outcome(ExitCode.DIFFERENCES),
            NOW, NOW, ManifestPublication(ManifestState.NOT_APPLICABLE),
            ReportIntent(False, Durability.NOT_APPLICABLE),
            left=ManifestDetails(1, 0, ZERO, ManifestTrustStatus.MATCHED),
            right=ManifestDetails(1, 1, DIGEST, ManifestTrustStatus.MATCHED),
            trust=TrustReport(TrustMode.REQUIRED, True),
            differences=differences(modified=1, unchanged=0),
        )
        self.assertNotIn("source", compare.as_dict())
        self.assertEqual(compare.as_dict()["coverage"]["main_file_data"], "not_observed")
        summary = ResultDocument(
            OperationIdentity(Command.SUMMARY, OPERATION_ID), Outcome(ExitCode.OK),
            NOW, NOW, ManifestPublication(ManifestState.NOT_APPLICABLE),
            ReportIntent(False, Durability.NOT_APPLICABLE),
            manifest=ManifestDetails(1, MAX_FILE_SIZE, DIGEST, ManifestTrustStatus.UNCHECKED),
            trust=TrustReport(TrustMode.DIAGNOSTIC, False),
        )
        self.assertEqual(summary.as_dict()["manifest"]["bytes"], MAX_FILE_SIZE)
        self.assertFalse(summary.as_dict()["manifest"]["trusted_sha256_verified"])

    def test_synthetic_create_and_recovery(self):
        verify = synthetic_verify()
        create = replace(
            verify, identity=OperationIdentity(Command.CREATE, OPERATION_ID),
            manifest=ManifestDetails(1, 0, DIGEST, ManifestTrustStatus.CREATED),
            publication=ManifestPublication(ManifestState.PUBLISHED, DIGEST, Durability.FILE_AND_DIRECTORY_FLUSHED),
            trust=TrustReport(None, None), differences=None,
        )
        self.assertEqual(create.as_dict()["publication"]["manifest"], "published")
        self.assertIsNone(create.as_dict()["trust"]["all_expected_matched"])
        recovered = ResultDocument(
            OperationIdentity(Command.RECOVER, OPERATION_ID), Outcome(ExitCode.OK), NOW, NOW,
            ManifestPublication(ManifestState.NOT_APPLICABLE), ReportIntent(False, Durability.NOT_APPLICABLE),
            recovery={"run_under_recovery_id": OTHER_ID, "observed_stage": "ERROR", "recovery_action": "inspect"},
        )
        self.assertEqual(recovered.as_dict()["run_under_recovery_id"], OTHER_ID)
        self.assertNotIn("source", recovered.as_dict())
        with self.assertRaises(ValueError):
            replace(recovered, recovery={
                "run_under_recovery_id": OPERATION_ID, "observed_stage": "ERROR", "recovery_action": "inspect",
            })
        with self.assertRaises(ValueError):
            replace(recovered, recovery={
                "run_under_recovery_id": OTHER_ID, "observed_stage": "ERROR", "recovery_action": "arbitrary",
            })

    def test_no_success_with_incomplete_observation_or_trust(self):
        result = synthetic_verify()
        for fields in (
            {"coverage": Coverage()},
            {"source": replace(result.source, stability=SourceStability.NOT_OBSERVED)},
            {"source": replace(result.source, budget=SourceIOBudget(0, accounting_complete=False))},
            {"trust": TrustReport(TrustMode.REQUIRED, False)},
            {"differences": differences(modified=1, unchanged=0)},
            {"differences": differences(unchanged=0)},
        ):
            with self.subTest(fields=fields), self.assertRaises(ValueError):
                replace(result, **fields)

    def test_malformed_difference_rows_rejected(self):
        result = synthetic_verify(differing=True)
        invalid = differences(modified=1, unchanged=0)
        invalid["modified"][0]["actual"]["size"] = True
        with self.assertRaises(ValueError):
            replace(result, differences=invalid)
        invalid = differences(modified=1, unchanged=0)
        invalid["modified"][0]["path"] = "../escape.txt"
        with self.assertRaises(ValueError):
            replace(result, differences=invalid)

    def test_snapshot_requires_readonly_observation(self):
        result = synthetic_verify()
        snapshot = replace(result.source.source, mode=SourceMode.SNAPSHOT)
        with self.assertRaises(ValueError):
            replace(result, source=SourceReport(snapshot, SourceIOBudget(0), SourceStability.OBSERVED_STABLE))
        observed = replace(
            result, source=SourceReport(snapshot, SourceIOBudget(0), SourceStability.OBSERVED_STABLE,
                                      ReadonlyObservation.READ_ONLY),
        )
        self.assertEqual(observed.as_dict()["source"]["readonly_observation"], "read_only")

    def test_completion_cannot_claim_unobserved_delivery(self):
        result = synthetic_verify(requested=True)
        with self.assertRaises(ValueError):
            CompletionEvent(result, result.outcome, ReportPublication(ReportState.NOT_ATTEMPTED),
                            StdoutDelivery.COMPLETE_LOCAL)
        with self.assertRaises(ValueError):
            CompletionEvent(result, result.outcome, ReportPublication(
                ReportState.PUBLISHED, Durability.FILE_AND_DIRECTORY_FLUSHED, DIGEST, 10,
            ), StdoutDelivery.FAILED)
        with self.assertRaises(ValueError):
            ReportPublication(ReportState.PUBLISHED, Durability.FILE_AND_DIRECTORY_FLUSHED, DIGEST,
                              RC1_LIMITS.max_report_bytes + 1)
        with self.assertRaises(ValueError):
            ReportPublication(ReportState.UNCERTAIN, Durability.UNCERTAIN, DIGEST, 1)

    def test_exit_taxonomy_and_safe_platform_code(self):
        for kind in ErrorKind:
            error = IntegrityError("private diagnostic", kind=kind, platform_code=5)
            report = error.as_report_error()
            self.assertNotIn("private diagnostic", str(report))
            self.assertEqual(report["platform_code"], 5)
            self.assertIn(error.exit_code, (2, 3, 4, 130))
        with self.assertRaises(ValueError):
            Outcome(ExitCode.DIFFERENCES, IntegrityError())
        with self.assertRaises(ValueError):
            Outcome(ExitCode.OPERATION_ERROR)


class SecurityAndJournalTests(unittest.TestCase):
    def test_symbolic_profiles_remain_unverified(self):
        windows = WindowsSecurityProfile()
        linux = LinuxSecurityProfile()
        self.assertTrue(windows.binding_pending)
        self.assertTrue(linux.binding_pending)
        self.assertFalse(windows.native_verified)
        self.assertFalse(linux.native_verified)
        self.assertEqual(WindowsObjectRole.STATE_DIRECTORY.access_mask, 0x001200A7)
        self.assertEqual(WindowsObjectRole.RUNS_DIRECTORY.access_mask, 0x001200A7)
        self.assertEqual(WindowsObjectRole.RUN_DIRECTORY.access_mask, 0x001200A3)
        self.assertEqual(WindowsObjectRole.LOCK.access_mask, 0x0012019F)
        self.assertEqual(WindowsObjectRole.STAGED_ARTIFACT.access_mask, 0x00130197)
        self.assertEqual(WindowsObjectRole.SQLITE_DB.access_mask, 0x0013019F)
        self.assertEqual(windows.mandatory_label_sid, "S-1-16-8192")
        self.assertEqual(linux.directory_mode, 0o700)
        self.assertEqual(linux.file_mode, 0o600)
        self.assertEqual(linux.umask, 0o077)
        for profile in (windows, linux):
            with self.assertRaises(BackendUnavailable):
                profile.require_native_verified()
        with self.assertRaises(ValueError):
            LinuxSecurityProfile(0, 1000)
        synthetic = WindowsSecurityProfile("S-1-5-21-1-2-3-1001", "S-1-5-21-1-2-3-513")
        self.assertFalse(synthetic.binding_pending)
        self.assertFalse(synthetic.native_verified)
        for value in ("not-a-sid", "S-1-5-4294967296", "S-1-5-01"):
            with self.assertRaises(ValueError):
                WindowsSecurityProfile(value)

    def test_observation_and_identity_bounds(self):
        physical = PhysicalIdentity(Platform.WINDOWS, 1, bytes(16))
        self.assertEqual(len(Observation(physical, ObjectKind.FILE, bytes(128)).payload), 128)
        with self.assertRaises(ValueError):
            Observation(physical, ObjectKind.DIRECTORY, bytes(129))
        with self.assertRaises(ValueError):
            PhysicalIdentity(Platform.WINDOWS, 1, bytes(15))
        with self.assertRaises(ValueError):
            PhysicalIdentity(Platform.LINUX, 1, 2)

    def test_journal_create_and_atomic_update_are_only_proposals(self):
        identity = OperationIdentity(Command.CREATE, OPERATION_ID)
        initial = JournalIntent(identity, JournalPhase.INTENT, False,
                                ManifestState.NOT_PUBLISHED, ReportState.NOT_REQUESTED)
        creation = JournalTransition(initial, JournalUpdate.CREATE_INTENT)
        self.assertEqual(creation.target_name, JOURNAL_NAME)
        self.assertEqual(creation.write_policy, JournalWritePolicy.CREATE_ONLY)
        prior = PhysicalIdentity(Platform.LINUX, 1, 2, 3)
        artifact = JournalArtifact(JournalArtifactRole.MANIFEST_STAGE, "manifest.tmp", prior, 65,
                                   DIGEST, "manifest.json")
        next_intent = replace(initial, phase=JournalPhase.PREPARED, artifacts=(artifact,))
        update = JournalTransition(next_intent, JournalUpdate.ADVANCE, JournalPhase.INTENT, DIGEST, prior)
        self.assertEqual(update.write_policy, JournalWritePolicy.REPLACE_CURRENT_INTENT)
        for transition in (creation, update):
            with self.assertRaises(BackendUnavailable):
                transition.commit()
        with self.assertRaises(ValueError):
            JournalTransition(next_intent, JournalUpdate.ADVANCE, JournalPhase.INTENT)

    def test_journal_create_must_publish_manifest_before_complete(self):
        identity = OperationIdentity(Command.CREATE, OPERATION_ID)
        prior = PhysicalIdentity(Platform.LINUX, 1, 2, 3)
        completed = JournalIntent(identity, JournalPhase.COMPLETE, False,
                                  ManifestState.PUBLISHED, ReportState.NOT_REQUESTED,
                                  manifest_evidence=PublishedArtifact(
                                      "manifest.json", prior, 65, DIGEST, Durability.FILE_AND_DIRECTORY_FLUSHED,
                                  ), result_exit_code=ExitCode.OK)
        with self.assertRaises(ValueError):
            JournalTransition(completed, JournalUpdate.ADVANCE, JournalPhase.PREPARED, DIGEST, prior)
        valid = JournalTransition(completed, JournalUpdate.ADVANCE, JournalPhase.MANIFEST_PUBLISHED, DIGEST, prior)
        self.assertEqual(valid.target_name, JOURNAL_NAME)
        with self.assertRaises(ValueError):
            JournalTransition(completed, JournalUpdate.ADVANCE, JournalPhase.ERROR, DIGEST, prior)

    def test_report_preparation_same_phase_is_narrow(self):
        identity = OperationIdentity(Command.CREATE, OPERATION_ID)
        prior = PhysicalIdentity(Platform.LINUX, 1, 2, 3)
        artifact = JournalArtifact(JournalArtifactRole.REPORT_STAGE, "report.tmp", prior, 50, DIGEST, "report.json")
        intent = JournalIntent(identity, JournalPhase.MANIFEST_PUBLISHED, True,
                               ManifestState.PUBLISHED, ReportState.NOT_ATTEMPTED, (artifact,),
                               manifest_evidence=PublishedArtifact(
                                   "manifest.json", prior, 65, DIGEST, Durability.FILE_AND_DIRECTORY_FLUSHED,
                               ))
        transition = JournalTransition(intent, JournalUpdate.PREPARE_REPORT,
                                       JournalPhase.MANIFEST_PUBLISHED, DIGEST, prior)
        self.assertEqual(transition.write_policy, JournalWritePolicy.REPLACE_CURRENT_INTENT)
        with self.assertRaises(ValueError):
            JournalTransition(replace(intent, artifacts=()), JournalUpdate.PREPARE_REPORT,
                              JournalPhase.MANIFEST_PUBLISHED, DIGEST, prior)


class GoldenManifestTests(unittest.TestCase):
    def test_g01_to_g05_exact_bytes(self):
        fixtures = (
            ("G01", [], 65, "cebe4b25db7b830432019bdea28bf1ddb66c15721dc563342aa1f1d4bc1a3312"),
            ("G02", [Entry("empty.bin", 0, EMPTY_DIGEST)], 170,
             "402b70b181ed9d73a7ccb556fc33bd5e126ac7305de94d3043e3089c0a5d0afd"),
            ("G03", [
                Entry("nested/😀 space.txt", 1, ZERO), Entry("z.txt", 0, EMPTY_DIGEST),
                Entry("nested/é.txt", 2, "f" * 64), Entry("空.txt", 3, ZERO),
                Entry("nested/ü.txt", 4, "f" * 64), Entry("a.txt", 0, EMPTY_DIGEST),
            ], 711, "fc5ed7abc10a3d24f38ac91791a0c056e020a3f6eb59be70ea4f7bc9113a52e6"),
            ("G04", [
                Entry("ls\u2028x.txt", 1, ZERO), Entry("ps\u2029y.txt", 2, "f" * 64),
                Entry("del\u007fx.txt", 0, EMPTY_DIGEST), Entry("nel\u0085x.txt", 3, ZERO),
            ], 491, "64cc65c6403640e979a31d3ea0bd1fac44be1b12568e84a0897b3591d47c96fa"),
            ("G05", [Entry("max.bin", MAX_FILE_SIZE, "f" * 64)], 186,
             "93accead54e8c05e8f783ee88d3ee0a30a39c02adb54b46cf1e898bff41b5fa0"),
        )
        for identifier, entries, length, digest in fixtures:
            with self.subTest(fixture=identifier):
                data = encode_manifest(entries)
                self.assertEqual(len(data), length)
                self.assertEqual(hashlib.sha256(data).hexdigest(), digest)
                self.assertEqual(encode_manifest(list(reversed(entries))), data)
                self.assertEqual(encode_manifest(decode_manifest(data)), data)

    def test_g06_raw_trust_and_canonical_digest(self):
        raw = (
            '{ "files": [ {"size":-0,"sha256":"' + EMPTY_DIGEST
            + '","path":"\\u00e9.txt"}], "schema":"backup-integrity/v1", "algorithm":"sha256" }\r\n'
        ).encode("ascii")
        expected_raw = "078af42e59bab9ab038cc9e40105eb85534fe3d65b432eadd75a089fde556693"
        expected_canonical = "3a0f156021381667f50904f64484611c271f519cdc28d8f00622f2c9d49474d7"
        self.assertEqual(len(raw), 179)
        self.assertEqual(hashlib.sha256(raw).hexdigest(), expected_raw)
        canonical = encode_manifest(decode_manifest(raw, expected_raw.upper()))
        self.assertEqual(len(canonical), 167)
        self.assertEqual(hashlib.sha256(canonical).hexdigest(), expected_canonical)
        with self.assertRaises(InvalidManifest) as caught:
            decode_manifest(raw, expected_canonical)
        self.assertEqual(caught.exception.kind, ErrorKind.TRUSTED_DIGEST_MISMATCH)

    def test_g07_g08_copied_synthetic_examples(self):
        examples = Path(__file__).parent.parent / "examples"
        for name, length, digest in (
            ("manifest.json", 411, "52165284cd196c5bc296d27bb1b10333149697399d6d7cfd2e24126a33bfc2d7"),
            ("manifest-changed.json", 416, "0168c10b50983dad017025e237a20ab4fde6cc749b25580e2eb312f5efa6e453"),
        ):
            with self.subTest(name=name):
                raw = (examples / name).read_bytes()
                self.assertEqual(len(raw), length)
                self.assertEqual(hashlib.sha256(raw).hexdigest(), digest)
                self.assertEqual(encode_manifest(decode_manifest(raw, digest)), raw)

    def test_portable_key_uses_original_components_and_nul_delimiters(self):
        self.assertEqual(portable_path_key("A/É.txt"), "a\x00é.txt\x00".encode("utf-8"))
        self.assertEqual(portable_path_key("a/é.txt"), portable_path_key("A/É.txt"))
        self.assertTrue(portable_path_key("a/b").startswith(portable_path_key("a")))
        self.assertFalse(portable_path_key("ab").startswith(portable_path_key("a")))


if __name__ == "__main__":
    unittest.main()
