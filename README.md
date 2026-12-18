# asan-triage

[![CI](https://github.com/noahv10fox-byte/asan-triage/actions/workflows/ci.yml/badge.svg)](https://github.com/noahv10fox-byte/asan-triage/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)
[![Python 3.10+](https://img.shields.io/badge/python-3.10+-blue.svg)](https://www.python.org/downloads/)

_Version: 0.3.0_

`asan-triage` reads sanitizer logs offline and turns them into a compact
triage list: sanitizer, bug kind, severity, faulting access, stack frames,
allocation/free sites, leak byte/object totals, UBSan location and a stable
fingerprint for deduplication. It understands AddressSanitizer, leak and UBSan
reports, plus basic HWAddressSanitizer, ThreadSanitizer and MemorySanitizer
headers, and accepts single logs, whole directories, several paths or stdin.

## Installation

```sh
python -m pip install -e .
asan-triage --version
```

## Showcase

Input (`demo-asan.log`) with a heap overflow, a leak and a UBSan error:

```text
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014 at pc 0x55
READ of size 4 at 0x602000000014 thread T0
    #0 0x55aa in main /src/demo.c:10:12
    #1 0x7fbb in __libc_start_main (/lib/libc.so.6+0x29d8f)
0x602000000014 is located 4 bytes to the right of 4-byte region [0x602000000010,0x602000000014)
allocated by thread T0 here:
    #0 0x7fcc in malloc (/lib/libasan.so+0x1)
    #1 0x55dd in main /src/demo.c:7:18
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/demo.c:10:12 in main
==7==ERROR: LeakSanitizer: detected memory leaks
Direct leak of 16 byte(s) in 1 object(s) allocated from:
    #0 0x1 in malloc (/lib/libasan.so+0x4)
    #1 0x2 in main /src/leak.c:7:14
SUMMARY: AddressSanitizer: 16 byte(s) leaked in 1 allocation(s).
lib.c:8: runtime error: division by zero
```

Run:

```console
$ asan-triage demo-asan.log
reports: 3 (high=1, medium=2, low=0)
1. [high] heap-buffer-overflow (AddressSanitizer)
   access: READ 4 bytes at 0x602000000014 (thread T0)
   summary: AddressSanitizer: heap-buffer-overflow /src/demo.c:10:12 in main
   context: 0x602000000014 is located 4 bytes to the right of 4-byte region [0x602000000010,0x602000000014)
   top frame: #0 main at /src/demo.c:10:12
   allocation site: #0 malloc at (/lib/libasan.so+0x1)
2. [medium] memory-leak (LeakSanitizer)
   leak: 16 bytes in 1 object(s)
   summary: AddressSanitizer: 16 byte(s) leaked in 1 allocation(s).
   context: Direct leak of 16 byte(s) in 1 object(s) allocated from:
   top frame: #0 malloc at (/lib/libasan.so+0x4)
3. [medium] runtime-error (UndefinedBehaviorSanitizer)
   summary: division by zero
   location: lib.c:8
```

Batch triage and CI gate:

```sh
asan-triage fuzz-corpus/                    # recursive, skips hidden paths and symlinks
asan-triage run1.log run2.log --dedup       # merge equal fingerprints, show xN
asan-triage crash.log --json --strict       # exit 1 when any report exists
cat asan.log | asan-triage - --dedup
```

- A directory is scanned recursively for regular, non-hidden files.
- `--dedup` merges reports with the same fingerprint (sanitizer, kind, top
  frame and UBSan location) and increments `occurrences`; text output shows
  `xN`. In multi-file runs, deduplication applies across the combined report.
- `--strict` exits with 1 when at least one report exists, 0 when none and 1
  on read errors. Without `--strict`, valid runs exit 0.
- Single-input JSON keeps `report_count`, `counts` and `reports`; each report
  includes `fingerprint`, `occurrences`, `access`, `leak_bytes`,
  `leak_objects`, `top_frame`, `allocation_site`, `free_site` and the full
  frame lists. Multi-file runs return `file_count`, `report_count`, `counts`
  and `files` with a per-file report list.
- Log bytes are decoded as UTF-8 with replacement characters so binary noise
  does not abort triage (documented limit below).

## Checks

- **Headers**: `==PID==ERROR:` or `==PID==WARNING:` lines for any
  `*Sanitizer` name. ASan `heap-buffer-overflow`, `heap-use-after-free`,
  `SEGV`, `stack-buffer-overflow` and similar kinds are extracted from the
  text before `on address`/`on unknown address`/`at pc`. `LeakSanitizer:
  detected memory leaks` becomes `memory-leak`. Unknown sanitizers are `low`.
- **Severity**: `AddressSanitizer` and `HWAddressSanitizer` are `high`;
  `LeakSanitizer`, `UndefinedBehaviorSanitizer`, `ThreadSanitizer` and
  `MemorySanitizer` are `medium`; other sanitizers are `low` unless the kind
  is a memory leak.
- **UBSan**: `file:line[:col]: runtime error: message` lines become a report
  with `location` and `runtime-error` kind, with or without a column number.
- **Access**: the first `READ`/`WRITE of size N at 0x... thread TN` line is
  captured; later duplicate access lines are ignored.
- **Frames**: `#N 0x... in func [location]` lines are grouped into top frames,
  allocation frames (`allocated by thread` / `previously allocated by
  thread`) and free frames (`freed by thread`). Thread creation stacks are
  ignored.
- **Leaks**: `Direct`/`Indirect leak of N byte(s) in M object(s)` blocks add
  up into `leak_bytes` and `leak_objects` for the LeakSanitizer report.
- **Summary**: a `SUMMARY:` line replaces the report summary and stops frame
  collection; other lines are ignored.

## CI integration (0.3.0)

The audit can run as a CI gate:

```sh
# SARIF 2.1.0 for code scanning dashboards
asan-triage asan.log --format sarif > asan-triage.sarif

# Gate only on high findings, hide low findings from reports
asan-triage asan.log --fail-on high --min-severity medium

# Accept current findings, then fail only on new ones
asan-triage asan.log --write-baseline baseline.json
asan-triage asan.log --baseline baseline.json --fail-on medium

# Suppress accepted findings with a code and an optional path glob
printf 'weak-setting sysctl.d/*\n' > .auditignore
asan-triage asan.log --ignore .auditignore --fail-on high
```

`--fail-on` accepts `none`, `low`, `medium` or `high`; `--strict` still means
"fail on any finding". `--format` accepts `text`, `json` or `sarif`, and
`--json` remains an alias for JSON. Baseline files store stable fingerprints
built from the rule code and message, not line numbers. `.auditignore` lines
use `<code> [path-glob]` and `#` comments.

## Limits

- This is a text parser for common LLVM/GCC sanitizer output, not a symbolizer.
  It does not resolve addresses to source lines or inlined frames, and it
  keeps only the stack frames that match the `#N 0x... in func` form.
- ThreadSanitizer, MemorySanitizer and HWAddressSanitizer reports are only
  recognized by their header and generic access/frame lines. TSan race
  details, MSan origins and HWASan tags are not decoded, and their kind is
  the raw header text.
- Leak reports with several `Direct leak` blocks are merged into one report
  per LeakSanitizer header; the individual leak stacks are concatenated into
  one frame list and the byte/object totals are summed. Only the first leak
  title is kept as `context`.
- A missing `SUMMARY:` line keeps the synthesized `Sanitizer: kind` summary.
  `==PID==ABORTING` and other trailer lines are ignored.
- Invalid UTF-8 bytes are replaced, not rejected, because crash logs often
  contain raw binary fragments. There is no size limit.
- Deduplication uses a short SHA-1 fingerprint of sanitizer, kind, top frame
  and UBSan location. Two different bugs with the same top frame and kind are
  merged, and two crashes in different PIDs of the same bug are merged.
- Directory scans read every regular non-hidden file, including unrelated
  logs; those simply contribute zero reports.

- - Bare sanitizer headers have no PID, so `pid` is `null`; severity still comes
  from the sanitizer class. Stack symbolization is not performed.

## Development

```sh
python -m ruff check .
python -m ruff format --check .
python -m mypy src
python -m pytest --cov --cov-fail-under=85
```

## License

MIT. See [LICENSE](LICENSE).
