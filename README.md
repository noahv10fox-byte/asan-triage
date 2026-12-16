# asan-triage

[![CI](https://github.com/noahv10fox-byte/asan-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/asan-triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.1.0_

`asan-triage` turns AddressSanitizer, LeakSanitizer and UndefinedBehaviorSanitizer
text reports into a short offline triage. It extracts the error kind, access
size and address, the top frame, allocation and free sites, and a summary line.
It reads log files or standard input, and can emit JSON for CI jobs.

## Installation

```sh
python -m pip install -e .
asan-triage --version
```

Development dependencies:

```sh
python -m pip install -e ".[dev]"
```

## Example

Given this report:

```text
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014 at pc 0x55 bp 0x7f sp 0x7f
READ of size 4 at 0x602000000014 thread T0
    #0 0x55aa in main /src/demo.c:10:12
    #1 0x7fbb in __libc_start_main (/lib/x86_64-linux-gnu/libc.so.6+0x29d8f)
0x602000000014 is located 4 bytes to the right of 4-byte region [0x602000000010,0x602000000014)
allocated by thread T0 here:
    #0 0x7fcc in malloc (/lib/x86_64-linux-gnu/libasan.so.8+0x1)
    #1 0x55dd in main /src/demo.c:7:18
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/demo.c:10:12 in main
```

the command prints:

```text
$ asan-triage report.log
reports: 1 (high=1, medium=0, low=0)
1. [high] heap-buffer-overflow (AddressSanitizer)
   access: READ 4 bytes at 0x602000000014 (thread T0)
   summary: AddressSanitizer: heap-buffer-overflow /src/demo.c:10:12 in main
   context: 0x602000000014 is located 4 bytes to the right of 4-byte region [0x602000000010,0x602000000014)
   top frame: #0 main at /src/demo.c:10:12
   allocation site: #0 malloc at (/lib/x86_64-linux-gnu/libasan.so.8+0x1)
```

Read standard input and emit JSON:

```sh
asan-triage - < report.log
asan-triage report.log --json
```

The JSON object contains `report_count`, `counts` (`high`, `medium`, `low`)
and a `reports` array with fields such as `sanitizer`, `kind`, `severity`,
`pid`, `access`, `summary`, `location`, `context`, `top_frame`,
`allocation_site`, `free_site`, `frames`, `allocation_frames` and
`free_frames`.

## Rules

- `AddressSanitizer` errors are `high` severity.
- `LeakSanitizer` and `UndefinedBehaviorSanitizer` findings are `medium`.
- Other sanitizer headers are `low`.
- A report is created by `==PID==ERROR/WARNING: ...Sanitizer: ...` headers and
  by UBSan lines shaped like `file:line:col: runtime error: message`.
- Frames under `allocated by thread` or `previously allocated by thread` go to
  `allocation_frames`; frames under `freed by thread` go to `free_frames`;
  frames under `Thread Tn created by` are ignored.
- `SUMMARY: ...` updates the current report summary.

## Limits

- The tool uses text patterns, not sanitizer internals. A changed or localized
  report format can lose fields or produce fewer reports.
- Frames without `in FUNCTION` are not extracted. Symbolized names are shown
  as printed; the tool does not run `llvm-symbolizer` or read debug info.
- It does not compare reports, suppress duplicates, or decide root cause. The
  severity is a fixed mapping by sanitizer, not a risk score.
- Leak details are summarized from the `Direct leak`/`Indirect leak` context
  line and the first stack; object sizes and counts are not parsed into
  separate fields.
- AddressSanitizer can report one error per process run. Combined logs are
  split by report headers, not by test name.
- Binary encodings, UTF-16 logs and Windows crash formats are not supported.
  The tool is read-only and works fully offline.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
