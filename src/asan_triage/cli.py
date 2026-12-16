"""Command-line interface for asan-triage."""

from __future__ import annotations

import argparse
import json
import sys
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .triage import parse_reports, render_text, report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asan-triage",
        description="Summarize AddressSanitizer, LeakSanitizer and UBSan reports.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument("path", help="report file path, or - to read standard input")
    parser.add_argument("--json", action="store_true", help="emit the triage as JSON")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    try:
        if args.path == "-":
            text = sys.stdin.read()
        else:
            text = Path(args.path).read_text(encoding="utf-8", errors="replace")
    except OSError as exc:
        print(f"error: cannot read {args.path}: {exc.strerror or exc}", file=sys.stderr)
        return 1
    reports = parse_reports(text)
    if args.json:
        print(json.dumps(report_to_dict(reports), indent=2))
    else:
        print(render_text(reports))
    return 0
