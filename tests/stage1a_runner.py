"""Run the retained 62 small tests and the Stage 1A regression suite."""

import json
import sys
import time
import unittest

from tests.stage1_runner import peak_rss_bytes


def main() -> int:
    start = time.monotonic()
    loader = unittest.defaultTestLoader
    retained = loader.loadTestsFromNames(("tests.test_stage1_contracts", "tests.test_manifest"))
    corrective = loader.loadTestsFromName("tests.test_stage1a_contracts")
    retained_count = retained.countTestCases()
    corrective_count = corrective.countTestCases()
    suite = unittest.TestSuite((retained, corrective))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    peak = peak_rss_bytes()
    elapsed = time.monotonic() - start
    summary = {
        "python": sys.version.split()[0],
        "retained_cases": retained_count,
        "new_regression_cases": corrective_count,
        "tests_run": result.testsRun,
        "passed": result.testsRun - len(result.failures) - len(result.errors)
        - len(result.skipped) - len(result.expectedFailures) - len(result.unexpectedSuccesses),
        "failures": len(result.failures),
        "errors": len(result.errors),
        "skipped": len(result.skipped),
        "expected_failures": len(result.expectedFailures),
        "unexpected_successes": len(result.unexpectedSuccesses),
        "peak_rss_bytes": peak,
        "elapsed_seconds": elapsed,
        "within_rss_budget": peak <= 256 * 1024 * 1024,
        "within_time_budget": elapsed <= 300,
    }
    print(json.dumps(summary, sort_keys=True))
    return int(not (
        retained_count == 62 and result.wasSuccessful()
        and summary["within_rss_budget"] and summary["within_time_budget"]
    ))


if __name__ == "__main__":
    raise SystemExit(main())
