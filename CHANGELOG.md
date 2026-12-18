# Changelog

All notable changes to this project are documented in this file.

## [0.3.0] - 2026-12-17

### Added

- Added bare `WARNING: ThreadSanitizer:`, `WARNING: MemorySanitizer:` and
  `ERROR: LeakSanitizer:` headers without the `==pid==` prefix.
- Added SARIF 2.1.0 output, severity thresholds (`--fail-on`, `--min-severity`),
  JSON baselines (`--write-baseline`, `--baseline`) and `.auditignore`
  suppression (`--ignore`).
- Tests for the new checks and for the CI gate: SARIF structure, baselines,
  ignore rules, severity thresholds and error handling.

## [0.2.0] - 2026-12-17

### Added

- Report fingerprints and `occurrences`, plus `--dedup` to merge equal reports
  in single-file and multi-file runs.
- Leak byte and object totals (`leak_bytes`, `leak_objects`) from
  `Direct`/`Indirect leak of N byte(s) in M object(s)` lines.
- Severity mapping for HWAddressSanitizer (`high`) and ThreadSanitizer,
  MemorySanitizer (`medium`).
- Multi-file, directory and strict-mode CLI support (`--strict` exits 1 when
  any report exists); combined JSON output with `file_count` and `files`.

### Fixed

- UBSan locations without a column number (`file.c:8: runtime error:`) now
  parse instead of being missed.
- `previously allocated by thread` blocks are captured as allocation frames.

### Tests

- Added tests for UBSan without column, other sanitizers, leak totals,
  deduplication, multi-file/directory scans, strict exit codes and a 300-case
  random fuzz loop.

## [0.1.0] - 2026-12-16

### Added

- Offline parsing of AddressSanitizer, LeakSanitizer and UBSan text reports.
- Extraction of access details, stack frames, allocation/free sites and
  summaries.
- Text and JSON output and stdin support.
- Tests, CI, tag-driven release workflow and MIT license.
