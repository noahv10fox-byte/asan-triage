from __future__ import annotations

import io
import json
import sys

import pytest

from asan_triage.cli import main
from asan_triage.triage import deduplicate_reports, parse_reports, render_text, report_to_dict

ASAN_HEAP = """\
=================================================================
==1234==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000014 at pc 0x55
READ of size 4 at 0x602000000014 thread T0
    #0 0x55aa in main /src/demo.c:10:12
    #1 0x7fbb in __libc_start_main (/lib/libc.so.6+0x29d8f)
0x602000000014 is located 4 bytes to the right of 4-byte region [0x602000000010,0x602000000014)
allocated by thread T0 here:
    #0 0x7fcc in malloc (/lib/libasan.so+0x1)
    #1 0x55dd in main /src/demo.c:7:18
SUMMARY: AddressSanitizer: heap-buffer-overflow /src/demo.c:10:12 in main
==1234==ABORTING
"""

ASAN_UAF = """\
==222==ERROR: AddressSanitizer: heap-use-after-free on address 0x603000000010 at pc 0x1
WRITE of size 8 at 0x603000000010 thread T2
    #0 0x1 in do_write /src/uaf.c:15:5
    #1 0x2 in main /src/uaf.c:22:3
freed by thread T0 here:
    #0 0x3 in free (/lib/libasan.so+0x2)
    #1 0x4 in release /src/uaf.c:9:2
previously allocated by thread T0 here:
    #0 0x5 in malloc (/lib/libasan.so+0x3)
    #1 0x6 in create /src/uaf.c:4:10
SUMMARY: AddressSanitizer: heap-use-after-free /src/uaf.c:15:5 in do_write
"""

LSAN_AND_UBSAN = """\
==333==ERROR: LeakSanitizer: detected memory leaks

Direct leak of 16 byte(s) in 1 object(s) allocated from:
    #0 0x1 in malloc (/lib/libasan.so+0x4)
    #1 0x2 in main /src/leak.c:7:14
SUMMARY: AddressSanitizer: 16 byte(s) leaked in 1 allocation(s).
lib.c:8:3: runtime error: division by zero
SUMMARY: UndefinedBehaviorSanitizer: undefined-behavior lib.c:8:3 in crash
"""


def test_heap_buffer_overflow_fields() -> None:
    reports = parse_reports(ASAN_HEAP)
    assert len(reports) == 1
    report = reports[0]
    assert report.sanitizer == "AddressSanitizer"
    assert report.kind == "heap-buffer-overflow"
    assert report.severity == "high"
    assert report.pid == 1234
    assert report.access_op == "READ"
    assert report.access_size == 4
    assert report.access_address == "0x602000000014"
    assert report.thread == "T0"
    assert report.summary == ("AddressSanitizer: heap-buffer-overflow /src/demo.c:10:12 in main")
    assert report.frames[0].function == "main"
    assert report.frames[0].location == "/src/demo.c:10:12"
    assert len(report.frames) == 2
    assert report.allocation_frames[0].function == "malloc"
    assert report.allocation_frames[1].function == "main"
    assert report.allocation_frames[1].location == "/src/demo.c:7:18"
    assert report.free_frames == []
    assert report.context is not None
    assert "4-byte region" in report.context


def test_use_after_free_has_free_and_allocation_sites() -> None:
    report = parse_reports(ASAN_UAF)[0]
    assert report.kind == "heap-use-after-free"
    assert report.severity == "high"
    assert report.access_op == "WRITE"
    assert report.access_size == 8
    assert report.thread == "T2"
    assert report.frames[0].function == "do_write"
    assert report.free_frames[0].function == "free"
    assert report.free_frames[1].function == "release"
    assert report.free_frames[1].location == "/src/uaf.c:9:2"
    assert report.allocation_frames[1].function == "create"
    assert report.allocation_frames[1].location == "/src/uaf.c:4:10"


def test_leak_and_ubsan_reports() -> None:
    reports = parse_reports(LSAN_AND_UBSAN)
    assert len(reports) == 2
    leak, ubsan = reports
    assert leak.sanitizer == "LeakSanitizer"
    assert leak.kind == "memory-leak"
    assert leak.severity == "medium"
    assert leak.context == "Direct leak of 16 byte(s) in 1 object(s) allocated from:"
    assert leak.frames[0].function == "malloc"
    assert leak.frames[1].location == "/src/leak.c:7:14"
    assert leak.summary == "AddressSanitizer: 16 byte(s) leaked in 1 allocation(s)."
    assert ubsan.sanitizer == "UndefinedBehaviorSanitizer"
    assert ubsan.kind == "runtime-error"
    assert ubsan.severity == "medium"
    assert ubsan.location == "lib.c:8:3"
    assert ubsan.summary == "UndefinedBehaviorSanitizer: undefined-behavior lib.c:8:3 in crash"
    assert ubsan.frames == []


def test_empty_and_noise_inputs() -> None:
    assert parse_reports("") == []
    assert parse_reports("plain log line\n    #0 0x1 in main /tmp/x.c:1\n") == []
    assert render_text([]) == "no sanitizer reports found"
    assert report_to_dict([]) == {
        "report_count": 0,
        "counts": {"high": 0, "medium": 0, "low": 0},
        "reports": [],
    }


def test_unknown_sanitizer_and_missing_access() -> None:
    text = "==9==ERROR: CustomSanitizer: odd event\nSUMMARY: CustomSanitizer: odd event in main\n"
    reports = parse_reports(text)
    assert len(reports) == 1
    report = reports[0]
    assert report.kind == "odd event"
    assert report.severity == "low"
    assert report.access_op is None
    assert report.summary == "CustomSanitizer: odd event in main"
    assert report.frames == []


def test_thread_creation_stack_is_ignored_and_duplicate_access_kept_first() -> None:
    text = """\
==77==ERROR: AddressSanitizer: SEGV on unknown address 0x0 at pc 0x1 bp 0x1 sp 0x1
READ of size 1 at 0x0 thread T0
WRITE of size 8 at 0x0 thread T0
Thread T1 created by T0 here:
    #0 0x1 in pthread_create /src/demo.c:1:1
SUMMARY: AddressSanitizer: SEGV /src/demo.c:9:1 in main
"""
    report = parse_reports(text)[0]
    assert report.kind == "SEGV"
    assert report.access_op == "READ"
    assert report.access_size == 1
    assert report.frames == []


def test_render_and_dict() -> None:
    reports = parse_reports(ASAN_HEAP + ASAN_UAF)
    text = render_text(reports)
    assert "reports: 2 (high=2, medium=0, low=0)" in text
    assert "1. [high] heap-buffer-overflow (AddressSanitizer)" in text
    assert "access: READ 4 bytes at 0x602000000014 (thread T0)" in text
    assert "top frame: #0 main at /src/demo.c:10:12" in text
    assert "allocation site: #0 malloc at (/lib/libasan.so+0x1)" in text
    assert "free site: #0 free at (/lib/libasan.so+0x2)" in text
    data = report_to_dict(reports)
    assert data["report_count"] == 2
    assert data["counts"] == {"high": 2, "medium": 0, "low": 0}
    first = data["reports"][0]
    assert first["access"] == {
        "op": "READ",
        "size": 4,
        "address": "0x602000000014",
        "thread": "T0",
    }
    assert first["top_frame"] == {
        "index": 0,
        "function": "main",
        "location": "/src/demo.c:10:12",
    }
    assert first["allocation_site"]["function"] == "malloc"
    assert first["free_site"] is None
    assert data["reports"][1]["free_site"]["function"] == "free"


def test_cli_file_json_stdin_and_errors(
    tmp_path, capsys: pytest.CaptureFixture[str], monkeypatch: pytest.MonkeyPatch
) -> None:
    report_file = tmp_path / "asan.log"
    report_file.write_text(ASAN_HEAP, encoding="utf-8")
    assert main([str(report_file)]) == 0
    out = capsys.readouterr().out
    assert "reports: 1 (high=1, medium=0, low=0)" in out
    assert "[high] heap-buffer-overflow (AddressSanitizer)" in out
    assert "top frame: #0 main at /src/demo.c:10:12" in out

    assert main([str(report_file), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["report_count"] == 1
    assert data["reports"][0]["kind"] == "heap-buffer-overflow"

    monkeypatch.setattr(sys, "stdin", io.StringIO(ASAN_UAF))
    assert main(["-"]) == 0
    assert "use-after-free" in capsys.readouterr().out

    assert main([str(tmp_path / "missing.log")]) == 1
    assert "cannot read" in capsys.readouterr().err

    with pytest.raises(SystemExit) as exc:
        main(["--version"])
    assert exc.value.code == 0
    assert capsys.readouterr().out.strip() == "asan-triage 0.2.0"


def test_ubsan_without_column_and_other_sanitizers() -> None:
    text = """\
lib.c:8: runtime error: division by zero
==10==ERROR: HWAddressSanitizer: tag-mismatch on address 0x1 at pc 0x1
READ of size 4 at 0x1 thread T0
    #0 0x1 in load /src/a.c:3:1
==11==WARNING: ThreadSanitizer: data race /src/t.c:9
==12==WARNING: MemorySanitizer: use-of-uninitialized-value
"""
    reports = parse_reports(text)
    assert [r.sanitizer for r in reports] == [
        "UndefinedBehaviorSanitizer",
        "HWAddressSanitizer",
        "ThreadSanitizer",
        "MemorySanitizer",
    ]
    assert reports[0].location == "lib.c:8"
    assert [r.severity for r in reports] == ["medium", "high", "medium", "medium"]
    assert reports[1].kind == "tag-mismatch"
    assert reports[2].kind == "data race /src/t.c:9"
    assert reports[3].severity == "medium"


def test_leak_byte_and_object_totals() -> None:
    text = """\
==5==ERROR: LeakSanitizer: detected memory leaks
Direct leak of 16 byte(s) in 1 object(s) allocated from:
    #0 0x1 in malloc (/lib/libasan.so+0x1)
    #1 0x2 in main /src/leak.c:7:14
Indirect leak of 8 byte(s) in 2 object(s) allocated from:
    #0 0x1 in calloc (/lib/libasan.so+0x2)
    #1 0x2 in main /src/leak.c:8:2
SUMMARY: AddressSanitizer: 24 byte(s) leaked in 3 allocation(s).
"""
    report = parse_reports(text)[0]
    assert report.leak_bytes == 24
    assert report.leak_objects == 3
    rendered = render_text([report])
    assert "leak: 24 bytes in 3 object(s)" in rendered
    data = report_to_dict([report])["reports"][0]
    assert data["leak_bytes"] == 24
    assert data["leak_objects"] == 3
    assert data["fingerprint"] == report.fingerprint


def test_dedup_merges_same_fingerprint() -> None:
    other_pid = ASAN_HEAP.replace("==1234==", "==9999==")
    reports = parse_reports(ASAN_HEAP + other_pid + ASAN_UAF)
    assert len(reports) == 3
    merged = deduplicate_reports(reports)
    assert len(merged) == 2
    assert merged[0].occurrences == 2
    assert merged[1].occurrences == 1
    rendered = render_text(merged)
    assert "heap-buffer-overflow (AddressSanitizer) x2" in rendered
    data = report_to_dict(merged)
    assert data["reports"][0]["occurrences"] == 2


def test_multi_file_directory_strict_and_dedup_cli(
    tmp_path, capsys: pytest.CaptureFixture[str]
) -> None:
    logs = tmp_path / "logs"
    nested = logs / "run2"
    nested.mkdir(parents=True)
    (logs / "run1.log").write_text(ASAN_HEAP, encoding="utf-8")
    (nested / "run2.log").write_text(ASAN_HEAP.replace("==1234==", "==4321=="), encoding="utf-8")
    (logs / "noise.log").write_text("plain output\n", encoding="utf-8")
    (logs / ".hidden").write_text(ASAN_UAF, encoding="utf-8")

    assert main([str(logs)]) == 0
    out = capsys.readouterr().out
    assert "run1.log" in out and "run2.log" in out and "noise.log" in out
    assert ".hidden" not in out
    assert "total reports: 2 (high=2, medium=0, low=0)" in out

    assert main([str(logs), "--strict"]) == 1
    capsys.readouterr()

    assert main([str(logs), "--dedup"]) == 0
    out = capsys.readouterr().out
    assert "x2" in out
    assert "total reports: 1 (high=1, medium=0, low=0)" in out

    assert main([str(logs), "--json"]) == 0
    data = json.loads(capsys.readouterr().out)
    assert data["file_count"] == 3
    assert data["report_count"] == 2


def test_fuzz_random_log_text_never_crashes() -> None:
    import random

    rng = random.Random(7)
    alphabet = "abc0123456789:=#[]()/\\ \t\n-+x._"
    for _ in range(300):
        text = "".join(rng.choice(alphabet) for _ in range(rng.randint(0, 240)))
        reports = parse_reports(text)
        merged = deduplicate_reports(reports)
        assert len(merged) <= len(reports)
