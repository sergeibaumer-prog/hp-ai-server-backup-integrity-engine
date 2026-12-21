"""Run only the small authorized contract and v1 codec unit tests."""

import ctypes
import json
import os
import sys
import time
import unittest


def peak_rss_bytes() -> int:
    if os.name == "nt":
        from ctypes import wintypes

        class Counters(ctypes.Structure):
            _fields_ = [
                ("cb", wintypes.DWORD),
                ("PageFaultCount", wintypes.DWORD),
                ("PeakWorkingSetSize", ctypes.c_size_t),
                ("WorkingSetSize", ctypes.c_size_t),
                ("QuotaPeakPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPagedPoolUsage", ctypes.c_size_t),
                ("QuotaPeakNonPagedPoolUsage", ctypes.c_size_t),
                ("QuotaNonPagedPoolUsage", ctypes.c_size_t),
                ("PagefileUsage", ctypes.c_size_t),
                ("PeakPagefileUsage", ctypes.c_size_t),
            ]

        counters = Counters()
        counters.cb = ctypes.sizeof(counters)
        kernel = ctypes.WinDLL("kernel32", use_last_error=True)
        kernel.GetCurrentProcess.restype = wintypes.HANDLE
        psapi = ctypes.WinDLL("psapi", use_last_error=True)
        get_info = psapi.GetProcessMemoryInfo
        get_info.argtypes = [wintypes.HANDLE, ctypes.POINTER(Counters), wintypes.DWORD]
        get_info.restype = wintypes.BOOL
        if not get_info(kernel.GetCurrentProcess(), ctypes.byref(counters), counters.cb):
            raise OSError("Peak working-set query failed")
        return int(counters.PeakWorkingSetSize)
    if sys.platform.startswith("linux"):
        import resource
        return resource.getrusage(resource.RUSAGE_SELF).ru_maxrss * 1024
    raise RuntimeError("Peak RSS measurement unavailable on this platform")


def main() -> int:
    start = time.monotonic()
    suite = unittest.defaultTestLoader.loadTestsFromNames(
        ("tests.test_stage1_contracts", "tests.test_manifest"),
    )
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    peak = peak_rss_bytes()
    elapsed = time.monotonic() - start
    summary = {
        "python": sys.version.split()[0],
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
        result.wasSuccessful() and summary["within_rss_budget"] and summary["within_time_budget"]
    ))


if __name__ == "__main__":
    raise SystemExit(main())
