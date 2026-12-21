"""Regression tests for S1-01 through S1-04, using synthetic result data."""

import unittest
from dataclasses import FrozenInstanceError, replace
from datetime import datetime, timedelta, tzinfo
from types import MappingProxyType

from backup_integrity.engine import (
    CompletionEvent, DifferenceSnapshot, ManifestDetails, ManifestPublication,
    ManifestTrustStatus, OperationIdentity, Outcome, ReportIntent,
    ReportPublication, ResultDocument, SourceReport, TrustReport,
)
from backup_integrity.errors import ErrorKind, ExitCode, IntegrityError, Stage
from backup_integrity.fs_types import (
    Command, Durability, ManifestState, ReportState, SourceIOBudget,
    StdoutDelivery, TrustMode,
)
from backup_integrity.manifest import canonical_json
from tests.test_stage1_contracts import (
    DIGEST, NOW, OPERATION_ID, OTHER_ID, ZERO, differences, synthetic_verify,
)


def details(files, byte_count, digest=DIGEST, trust=ManifestTrustStatus.MATCHED):
    return ManifestDetails(files, byte_count, digest, trust)


def source_report(actual_bytes):
    source = synthetic_verify().source
    contract = replace(source.source, max_source_bytes=actual_bytes)
    return SourceReport(contract, SourceIOBudget(actual_bytes, actual_bytes), source.stability)


def comparison(command, payload, expected_bytes, actual_bytes):
    counts = payload["counts"]
    expected_count = counts["missing"] + counts["modified"] + counts["unchanged"]
    actual_count = counts["additional"] + counts["modified"] + counts["unchanged"]
    changed = any(counts[key] for key in ("missing", "additional", "modified"))
    outcome = Outcome(ExitCode.DIFFERENCES if changed else ExitCode.OK)
    if command == Command.VERIFY:
        return replace(
            synthetic_verify(), outcome=outcome, differences=payload,
            manifest=details(expected_count, expected_bytes), source=source_report(actual_bytes),
        )
    return ResultDocument(
        OperationIdentity(Command.COMPARE, OPERATION_ID), outcome, NOW, NOW,
        ManifestPublication(ManifestState.NOT_APPLICABLE),
        ReportIntent(False, Durability.NOT_APPLICABLE),
        left=details(expected_count, expected_bytes),
        right=details(actual_count, actual_bytes, ZERO),
        trust=TrustReport(TrustMode.REQUIRED, True), differences=payload,
    )


def created_manifest(manifest_bytes, actual_bytes):
    return replace(
        synthetic_verify(), identity=OperationIdentity(Command.CREATE, OPERATION_ID),
        source=source_report(actual_bytes), differences=None,
        manifest=details(1, manifest_bytes, DIGEST, ManifestTrustStatus.CREATED),
        publication=ManifestPublication(ManifestState.PUBLISHED, DIGEST, Durability.FILE_AND_DIRECTORY_FLUSHED),
        trust=TrustReport(None, None),
    )


def changed_file(expected_size, actual_size, path="different.txt"):
    return {
        "path": path,
        "expected": {"size": expected_size, "sha256": ZERO},
        "actual": {"size": actual_size, "sha256": DIGEST},
    }


def category_payload(missing=(), additional=(), modified=()):
    return {
        "counts": {
            "missing": len(missing), "additional": len(additional),
            "modified": len(modified), "unchanged": 0,
        },
        "missing": list(missing), "additional": list(additional), "modified": list(modified),
    }


class VerifyByteConsistencyTests(unittest.TestCase):
    def test_s1_01_verify_rejects_both_directions_of_unequal_bytes_without_differences(self):
        for expected, actual in ((1, 0), (0, 1), (1024, 1023), (1023, 1024)):
            with self.subTest(expected=expected, actual=actual), self.assertRaisesRegex(
                ValueError, "Manifest byte total disagrees",
            ):
                comparison(Command.VERIFY, differences(), expected, actual)

    def test_s1_01_verify_accepts_equal_empty_and_nonzero_bytes(self):
        for total in (0, 1, 1024, 2**53 + 1):
            with self.subTest(total=total):
                result = comparison(Command.VERIFY, differences(), total, total).as_dict()
                self.assertEqual(result["exit_code"], 0)
                self.assertEqual(result["manifest"]["bytes"], total)
                self.assertEqual(result["source"]["io_budget"]["source_bytes_read"], str(total))

    def test_s1_01_create_rejects_unequal_manifest_and_source_bytes(self):
        for expected, actual in ((1, 0), (0, 1), (500, 499), (499, 500)):
            with self.subTest(expected=expected, actual=actual), self.assertRaisesRegex(
                ValueError, "Manifest byte total disagrees",
            ):
                created_manifest(expected, actual)

    def test_s1_01_create_accepts_equal_empty_and_nonzero_bytes(self):
        for total in (0, 5, 2**53 + 1):
            with self.subTest(total=total):
                document = created_manifest(total, total).as_dict()
                self.assertEqual(document["status"], "ok")
                self.assertEqual(document["manifest"]["bytes"], total)
                self.assertEqual(document["source"]["io_budget"]["source_bytes_read"], str(total))
                self.assertNotIn("differences", document)

    def test_s1_01_verify_accepts_genuine_differences_with_unequal_or_equal_sizes(self):
        for expected, actual in ((1, 2), (2, 1), (1, 1), (0, 1), (1, 0)):
            with self.subTest(expected=expected, actual=actual):
                payload = category_payload(modified=(changed_file(expected, actual),))
                result = comparison(Command.VERIFY, payload, expected, actual).as_dict()
                self.assertEqual(result["exit_code"], 1)
                self.assertEqual(result["manifest"]["bytes"], expected)
                self.assertEqual(result["source"]["io_budget"]["source_bytes_read"], str(actual))

    def test_s1_01_verify_accepts_missing_and_additional_size_differences(self):
        for payload, expected, actual in (
            (category_payload(missing=("gone.txt",)), 7, 0),
            (category_payload(additional=("new.txt",)), 0, 7),
        ):
            with self.subTest(payload=payload):
                result = comparison(Command.VERIFY, payload, expected, actual).as_dict()
                self.assertEqual(result["exit_code"], 1)


class DifferenceCategoryTests(unittest.TestCase):
    def _reject_for_both_commands(self, payload):
        for command in (Command.VERIFY, Command.COMPARE):
            with self.subTest(command=command), self.assertRaisesRegex(
                ValueError, "disjoint raw paths",
            ):
                comparison(command, payload, 0, 1 if payload["modified"] else 0)

    def test_s1_02_missing_and_additional_overlap(self):
        self._reject_for_both_commands(category_payload(
            missing=("a.txt", "shared.txt"), additional=("b.txt", "shared.txt"),
        ))

    def test_s1_02_missing_and_modified_overlap(self):
        self._reject_for_both_commands(category_payload(
            missing=("a.txt", "shared.txt"), modified=(changed_file(0, 1, "shared.txt"),),
        ))

    def test_s1_02_additional_and_modified_overlap(self):
        self._reject_for_both_commands(category_payload(
            additional=("a.txt", "shared.txt"), modified=(changed_file(0, 1, "shared.txt"),),
        ))

    def test_s1_02_three_way_overlap(self):
        self._reject_for_both_commands(category_payload(
            missing=("shared.txt",), additional=("shared.txt",),
            modified=(changed_file(0, 1, "shared.txt"),),
        ))

    def test_s1_02_disjoint_interleaved_categories_accepted(self):
        payload = category_payload(
            missing=("a.txt", "f.txt"), additional=("b.txt", "e.txt"),
            modified=(changed_file(0, 1, "c.txt"), changed_file(0, 1, "d.txt")),
        )
        for command in (Command.VERIFY, Command.COMPARE):
            with self.subTest(command=command):
                document = comparison(command, payload, 0, 2).as_dict()
                self.assertEqual(document["exit_code"], 1)
                self.assertEqual(document["differences"], payload)

    def test_s1_02_raw_spelling_is_exact_not_casefold_or_unicode_normalized(self):
        # A rename may appear as missing/additional with different raw spelling.
        for missing, additional in (("A.txt", "a.txt"), ("é.txt", "é.txt")):
            payload = category_payload(missing=(missing,), additional=(additional,))
            with self.subTest(missing=missing, additional=additional):
                for command in (Command.VERIFY, Command.COMPARE):
                    self.assertEqual(comparison(command, payload, 0, 0).outcome.exit_code, ExitCode.DIFFERENCES)

    def test_s1_02_duplicates_and_unsorted_paths_within_category_still_rejected(self):
        for payload in (
            category_payload(missing=("same.txt", "same.txt")),
            category_payload(additional=("z.txt", "a.txt")),
            category_payload(modified=(changed_file(0, 1, "same.txt"), changed_file(0, 1, "same.txt"))),
        ):
            with self.subTest(payload=payload), self.assertRaisesRegex(ValueError, "unique and ordered"):
                comparison(Command.COMPARE, payload, 0, 0)


class ResultImmutabilityTests(unittest.TestCase):
    @staticmethod
    def _mutable_fixture():
        return category_payload(
            missing=("gone.txt",), additional=("new.txt",), modified=(changed_file(0, 1),),
        )

    def test_s1_03_mutating_original_input_does_not_change_result(self):
        supplied = self._mutable_fixture()
        result = comparison(Command.VERIFY, supplied, 0, 1)
        original_wire = canonical_json(result.as_dict())

        supplied["counts"]["modified"] = 0
        supplied["missing"].append("other.txt")
        supplied["additional"].clear()
        supplied["modified"][0]["path"] = "bad.txt"
        supplied["modified"][0]["expected"]["sha256"] = DIGEST
        supplied["modified"][0]["actual"]["size"] = 999
        supplied["modified"].append(changed_file(1, 2))
        supplied["counts"] = {}
        self.assertEqual(canonical_json(result.as_dict()), original_wire)

    def test_s1_03_mutating_serialized_wire_tree_does_not_change_result(self):
        result = comparison(Command.VERIFY, self._mutable_fixture(), 0, 1)
        original_wire = canonical_json(result.as_dict())
        exported = result.as_dict()
        exported["differences"]["counts"]["modified"] = 99
        exported["differences"]["missing"].clear()
        exported["differences"]["additional"].append("other.txt")
        exported["differences"]["modified"][0]["path"] = "other.txt"
        exported["differences"]["modified"][0]["expected"]["size"] = 99
        exported["differences"]["modified"][0]["actual"]["sha256"] = ZERO
        exported["source"]["io_budget"]["source_bytes_read"] = "999"
        exported["manifest"]["trust"]["status"] = "created"
        exported["coverage"]["main_file_data"] = "incomplete"
        exported["publication"]["manifest"] = "published"
        exported["trust"]["all_expected_matched"] = False
        self.assertEqual(canonical_json(result.as_dict()), original_wire)

    def test_s1_03_internal_difference_snapshot_has_no_mutable_container(self):
        result = comparison(Command.COMPARE, self._mutable_fixture(), 0, 1)
        snapshot = result.differences
        self.assertIsInstance(snapshot, DifferenceSnapshot)
        with self.assertRaises(TypeError):
            snapshot["counts"]["missing"] = 20
        with self.assertRaises(TypeError):
            snapshot["missing"][0] = "changed.txt"
        with self.assertRaises(TypeError):
            snapshot["additional"][0] = "changed.txt"
        with self.assertRaises(TypeError):
            snapshot["modified"][0]["path"] = "changed.txt"
        with self.assertRaises(TypeError):
            snapshot["modified"][0]["expected"]["size"] = 20
        with self.assertRaises(TypeError):
            snapshot["modified"][0]["actual"]["size"] = 20
        with self.assertRaises(FrozenInstanceError):
            snapshot.missing = ("changed.txt",)

    def test_s1_03_replace_reuses_snapshot_but_revalidates_result(self):
        result = comparison(Command.COMPARE, self._mutable_fixture(), 0, 1)
        copied = replace(result, result_at=NOW + timedelta(seconds=1))
        self.assertIs(copied.differences, result.differences)
        self.assertEqual(copied.as_dict()["differences"], result.as_dict()["differences"])
        with self.assertRaises(ValueError):
            replace(result, outcome=Outcome(ExitCode.OK))
        with self.assertRaises(ValueError):
            replace(result, left=details(1, 0))

    def test_s1_03_wire_shape_and_order_preserved(self):
        supplied = self._mutable_fixture()
        snap = DifferenceSnapshot(supplied)
        self.assertEqual(snap.as_dict(), supplied)
        first, second = snap.as_dict(), snap.as_dict()
        self.assertIsNot(first, second)
        self.assertIsNot(first["counts"], second["counts"])
        self.assertIsNot(first["modified"][0]["expected"], second["modified"][0]["expected"])
        self.assertEqual(canonical_json(first), canonical_json(supplied))

    def test_s1_03_recovery_input_and_serialization_are_detached(self):
        supplied = {
            "run_under_recovery_id": OTHER_ID, "observed_stage": "ERROR", "recovery_action": "inspect",
        }
        # A mappingproxy supplied by a caller can have a mutable backing map.
        for backing in (supplied.copy(), MappingProxyType(supplied.copy())):
            result = ResultDocument(
                OperationIdentity(Command.RECOVER, OPERATION_ID), Outcome(ExitCode.OK),
                NOW, NOW, ManifestPublication(ManifestState.NOT_APPLICABLE),
                ReportIntent(False, Durability.NOT_APPLICABLE), recovery=backing,
            )
            wire = result.as_dict()
            if isinstance(backing, dict):
                backing["observed_stage"] = "COMPLETE"
                backing["recovery_action"] = "invalid"
            exported = result.as_dict()
            exported["run_under_recovery_id"] = OPERATION_ID
            exported["recovery_action"] = "invalid"
            self.assertEqual(result.as_dict(), wire)
            self.assertEqual(replace(result).as_dict(), wire)
            with self.assertRaises(TypeError):
                result.recovery["recovery_action"] = "invalid"

        mutable_backing = supplied.copy()
        result = ResultDocument(
            OperationIdentity(Command.RECOVER, OPERATION_ID), Outcome(ExitCode.OK),
            NOW, NOW, ManifestPublication(ManifestState.NOT_APPLICABLE),
            ReportIntent(False, Durability.NOT_APPLICABLE), recovery=MappingProxyType(mutable_backing),
        )
        mutable_backing["recovery_action"] = "invalid"
        self.assertEqual(result.as_dict()["recovery_action"], "inspect")

    def test_s1_03_error_and_completion_are_detached_from_mutable_exception(self):
        for build in (
            lambda error: Outcome.from_error(error),
            lambda error: Outcome(ExitCode.OPERATION_ERROR, error),
        ):
            exception = IntegrityError(kind=ErrorKind.OPERATION_FAILED, stage=Stage.PREFLIGHT, platform_code=5)
            outcome = build(exception)
            result = ResultDocument(
                OperationIdentity(Command.SUMMARY, OPERATION_ID), outcome,
                NOW, NOW, ManifestPublication(ManifestState.NOT_APPLICABLE),
                ReportIntent(False, Durability.NOT_APPLICABLE),
            )
            event = CompletionEvent(
                result, outcome, ReportPublication(ReportState.NOT_REQUESTED), StdoutDelivery.COMPLETE_LOCAL,
            )
            initial_result = canonical_json(result.as_dict())
            initial_event = canonical_json(event.as_dict())
            exception.kind = ErrorKind.TRUSTED_DIGEST_MISSING
            exception.stage = Stage.MANIFEST_TRUST
            exception.platform_code = 9
            result.as_dict()["error"]["kind"] = "invalid_manifest"
            event.as_dict()["error"]["platform_code"] = 22
            self.assertEqual(canonical_json(result.as_dict()), initial_result)
            self.assertEqual(canonical_json(event.as_dict()), initial_event)
            self.assertEqual(replace(outcome).fields(), outcome.fields())
            with self.assertRaises(FrozenInstanceError):
                outcome.error.kind = ErrorKind.INVALID_MANIFEST

    def test_s1_03_timestamps_detach_from_caller_owned_timezone(self):
        class MutableTimezone(tzinfo):
            def __init__(self):
                self.offset = timedelta(hours=2)

            def utcoffset(self, dt):
                return self.offset

            def dst(self, dt):
                return timedelta(0)

        zone = MutableTimezone()
        timestamp = datetime(2026, 12, 21, 12, tzinfo=zone)
        result = replace(synthetic_verify(), started_at=timestamp, result_at=timestamp)
        before = result.as_dict()
        zone.offset = timedelta(hours=3)
        self.assertEqual(result.as_dict(), before)
        self.assertTrue(before["started_at"].startswith("2026-12-21T10:00:00"))


class CompareByteConsistencyTests(unittest.TestCase):
    def test_s1_04_compare_rejects_unequal_totals_without_differences(self):
        for left, right in ((1, 2), (2, 1), (0, 1), (1, 0)):
            with self.subTest(left=left, right=right), self.assertRaisesRegex(
                ValueError, "Manifest byte totals disagree",
            ):
                comparison(Command.COMPARE, differences(), left, right)

    def test_s1_04_compare_accepts_equal_zero_nonzero_and_large_totals(self):
        for total in (0, 1, 2**53 + 1):
            with self.subTest(total=total):
                result = comparison(Command.COMPARE, differences(), total, total).as_dict()
                self.assertEqual(result["exit_code"], 0)
                self.assertEqual(result["left"]["bytes"], total)
                self.assertEqual(result["right"]["bytes"], total)
                # Semantically equal manifests may have distinct raw digest bytes.
                self.assertNotEqual(result["left"]["sha256"], result["right"]["sha256"])

    def test_s1_04_compare_accepts_genuine_differences_with_unequal_or_equal_totals(self):
        for expected, actual in ((1, 2), (2, 1), (1, 1)):
            with self.subTest(expected=expected, actual=actual):
                payload = category_payload(modified=(changed_file(expected, actual),))
                result = comparison(Command.COMPARE, payload, expected, actual).as_dict()
                self.assertEqual(result["exit_code"], 1)
                self.assertEqual(result["left"]["bytes"], expected)
                self.assertEqual(result["right"]["bytes"], actual)

    def test_s1_04_compare_accepts_missing_and_additional_with_unequal_totals(self):
        for payload, left, right in (
            (category_payload(missing=("gone.txt",)), 5, 0),
            (category_payload(additional=("new.txt",)), 0, 6),
        ):
            with self.subTest(payload=payload):
                self.assertEqual(comparison(Command.COMPARE, payload, left, right).outcome.exit_code, ExitCode.DIFFERENCES)


if __name__ == "__main__":
    unittest.main()
