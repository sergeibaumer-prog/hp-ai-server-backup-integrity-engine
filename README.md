# Backup Integrity Engine

Backup Integrity Engine is an offline Python module for **HP Local AI Server Automation**. It defines how to describe a backup generation, validate its manifest, and report a verification attempt. The manifest codec and operation contracts are implemented. The end-to-end filesystem engine is still under development.

**Snapshot:** TASK-006, Stage 01A. This repository is a development snapshot for engineering review. Use it with synthetic data. Keep using your established backup and restore checks for real data.

## What this snapshot demonstrates

- A versioned JSON manifest with relative paths, file sizes, and SHA-256 digests. The codec emits deterministic UTF-8 bytes and rejects malformed entries, duplicate paths, and conflicting names.
- Explicit request, result, and completion contracts. Structured outcomes distinguish an observed result from a requested operation or a caller assertion.
- Separate models for source byte budgets, source stability, journal transitions, and publication outcomes. These models define what a later backend must report.
- Fail-closed command handling. Operations that require a verified backend return a structured `backend_unavailable` error before opening backup data.

A manifest digest can be checked against an expected digest obtained from a trusted source. A match checks the manifest bytes against that reference. It does not establish who created the manifest or verify a backup tree on its own.

## Architecture

| Layer | Files | Responsibility |
| --- | --- | --- |
| CLI | `backup_integrity/cli.py` | Parse `create`, `verify`, `compare`, `summary`, and `recover` requests. Emit structured results and completion events. |
| Operation contracts | `engine.py`, `errors.py`, `fs_types.py` | Model request validation, resource limits, state, trust and coverage, and result invariants. |
| Manifest and paths | `manifest.py`, `paths.py` | Encode and decode manifests, check expected digests, and validate portable path components. |
| Journal contracts | `journal.py` | Model operation phases and proposed publication transitions. Native journal writes and crash recovery are future work. |
| Filesystem code | `filesystem.py`, `fs_posix.py`, `fs_windows.py` | Retained filesystem implementation from the earlier baseline. The Stage 01A command path does not call it. |
| Tests and examples | `tests/`, `examples/` | Contract and regression tests, legacy test sources, and synthetic manifest fixtures. |

Stage 01A adds regression coverage for consistent byte totals, disjoint difference categories, immutable result snapshots, and consistent comparisons of equal manifests.

## Quick start

Python 3.11+ is declared in the package metadata. The commands below run from a source checkout with Python 3.12 and use only the standard library.

```sh
python -m backup_integrity --help
python -c "from pathlib import Path; from backup_integrity.manifest import decode_manifest; print(len(decode_manifest(Path('examples/manifest.json').read_bytes())), 'manifest entries')"
```

The example prints `3 manifest entries`. Reading and decoding this synthetic document does not inspect a backup directory.

## Tests

Run the Stage 01A suite from the repository root. It selects 62 retained contract and codec tests and 25 Stage 01A regression tests.

**Linux**

```sh
LC_ALL=C LANGUAGE=C python -B -m tests.stage1a_runner
```

**Windows PowerShell**

```powershell
$env:LC_ALL = 'C'
$env:LANGUAGE = 'C'
py -3.12 -B -m tests.stage1a_runner
```

The Stage 01A review record reports **87 passed** on Windows with Python 3.12.14. The same 87 tests passed during preparation of this snapshot on Linux with Python 3.12.16 and the C locale. The no-filesystem-access test mocks `os.stat`; on Linux, `C.UTF-8` can cause Python's `argparse` to look for message catalogs while that mock is active. The CI job selects the C locale for a reproducible run.

Use the explicit runner for this snapshot. `tests/test_cli.py` and `tests/test_filesystem.py` preserve earlier v1 test sources, including legacy CLI expectations. A full `unittest discover` also runs those files and is outside the 87-test baseline. This suite does not establish native NTFS or ext4 support.

## Current limitations

- The Stage 01A CLI does not create, verify, compare, summarize, or recover an on-disk backup operation end to end. These command names describe the interface under development.
- Native Windows and Linux integration, source snapshot and state binding, durable publication, and crash recovery remain under development. The snapshot does not establish filesystem, permission, or crash-safety guarantees.
- The manifest codec operates in memory. Bounded streaming, a disk-backed index, and end-to-end verification for large backup sets are planned.
- The current checks cover manifest entries and file-content digests. Complete coverage of alternate streams, hard-link topology, and other filesystem metadata has not been established.

## Development approach

The project owner defines the requirements, reviews implementation decisions, and controls which changes are accepted. AI-assisted development supports implementation and test drafting. Human engineering review evaluates trade-offs, checks results, and decides which claims the evidence supports. Stage 01A uses independently reviewed findings to drive corrective changes and regression tests.

The source package, retained test sources, and synthetic fixtures come from the Stage 01A review archive. Internal review records, operational logs, and host-specific material are excluded from this snapshot.

Licensing terms are pending the project owner's decision.
