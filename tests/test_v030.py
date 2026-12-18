"""Tests for 0.3.0 features."""

from __future__ import annotations

import json
from pathlib import Path

from asan_triage.cli import main
from asan_triage.triage import parse_reports

BARE_LOG = """WARNING: ThreadSanitizer: data race x.cc:10
  #0 0x401000 in main x.cc:10
WARNING: MemorySanitizer: use-of-uninitialized-value
  #1 0x402000 in helper y.cc:20
==7==ERROR: AddressSanitizer: heap-buffer-overflow on address 0x602000000010
  #0 crash z.cc:30
"""


def test_v030_bare_tsan_and_msan_headers() -> None:
    reports = parse_reports(BARE_LOG)
    assert [(r.sanitizer, r.kind, r.severity) for r in reports] == [
        ("ThreadSanitizer", "data race x.cc:10", "medium"),
        ("MemorySanitizer", "use-of-uninitialized-value", "medium"),
        ("AddressSanitizer", "heap-buffer-overflow", "high"),
    ]
    assert reports[0].frames[0].function == "main"
    assert reports[1].frames[0].function == "helper"


def test_v030_gate_sarif_baseline_and_fail_on(tmp_path: Path, capsys) -> None:
    log = tmp_path / "asan.log"
    log.write_text(BARE_LOG, encoding="utf-8")
    assert main([str(log)]) == 0
    capsys.readouterr()
    assert main([str(log), "--fail-on", "high"]) == 1
    capsys.readouterr()
    assert main([str(log), "--format", "sarif"]) == 0
    sarif = json.loads(capsys.readouterr().out)
    assert sarif["version"] == "2.1.0"
    assert len(sarif["runs"][0]["results"]) == 3
    baseline = tmp_path / "baseline.json"
    assert main([str(log), "--write-baseline", str(baseline)]) == 0
    capsys.readouterr()
    assert main([str(log), "--baseline", str(baseline), "--fail-on", "low"]) == 0
    assert "suppressed:" in capsys.readouterr().out
    ignore = tmp_path / ".auditignore"
    ignore.write_text("heap-buffer-overflow\n", encoding="utf-8")
    assert main([str(log), "--ignore", str(ignore), "--fail-on", "high"]) == 0
    assert "suppressed:" in capsys.readouterr().out
