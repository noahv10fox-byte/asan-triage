"""Command-line interface for asan-triage."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .triage import Report, deduplicate_reports, parse_reports, render_text, report_to_dict


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="asan-triage",
        description="Summarize AddressSanitizer, LeakSanitizer and UBSan reports.",
    )
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    parser.add_argument(
        "paths",
        nargs="+",
        metavar="path",
        help="report file, directory of logs, or - for standard input",
    )
    parser.add_argument("--json", action="store_true", help="emit the triage as JSON")
    parser.add_argument(
        "--dedup",
        action="store_true",
        help="merge reports with the same fingerprint and count occurrences",
    )
    parser.add_argument(
        "--strict",
        action="store_true",
        help="exit with status 1 when at least one sanitizer report is found",
    )
    return parser


def _collect_files(paths: Sequence[str]) -> tuple[list[tuple[str, Path | None]], list[str]]:
    inputs: list[tuple[str, Path | None]] = []
    errors: list[str] = []
    for raw in paths:
        if raw == "-":
            inputs.append(("-", None))
            continue
        path = Path(raw)
        if path.is_dir():
            found = [
                item
                for item in sorted(path.rglob("*"))
                if item.is_file()
                and not item.is_symlink()
                and not any(part.startswith(".") for part in item.relative_to(path).parts)
            ]
            if not found:
                errors.append(f"error: directory {raw} contains no files")
            for item in found:
                inputs.append((str(item), item))
        elif path.is_file():
            inputs.append((raw, path))
        else:
            errors.append(f"error: cannot read {raw}: no such file or directory")
    return inputs, errors


def _read_text(path: Path | None) -> str:
    if path is None:
        buffer = getattr(sys.stdin, "buffer", None)
        if buffer is None:
            text: str = sys.stdin.read()
            return text
        data: bytes = buffer.read()
        return data.decode("utf-8", errors="replace")
    return path.read_bytes().decode("utf-8", errors="replace")


def main(argv: Sequence[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)
    inputs, errors = _collect_files(args.paths)
    had_error = bool(errors)
    for message in errors:
        print(message, file=sys.stderr)

    results: list[tuple[str, list[Report]]] = []
    for label, path in inputs:
        try:
            text = _read_text(path)
        except OSError as exc:
            print(f"error: cannot read {label}: {exc.strerror or exc}", file=sys.stderr)
            had_error = True
            continue
        reports = parse_reports(text)
        if args.dedup:
            reports = deduplicate_reports(reports)
        results.append((label, reports))

    single = len(args.paths) == 1 and (args.paths[0] == "-" or Path(args.paths[0]).is_file())
    all_reports = [report for _, reports in results for report in reports]
    if args.dedup and not single:
        all_reports = deduplicate_reports(all_reports)
    counts = Counter(report.severity for report in all_reports)

    if args.json:
        if single and len(results) == 1:
            print(json.dumps(report_to_dict(results[0][1]), indent=2))
        else:
            payload = {
                "file_count": len(results),
                "report_count": len(all_reports),
                "counts": {
                    "high": counts.get("high", 0),
                    "medium": counts.get("medium", 0),
                    "low": counts.get("low", 0),
                },
                "files": [{"path": label, **report_to_dict(reports)} for label, reports in results],
            }
            print(json.dumps(payload, indent=2))
    elif single and len(results) == 1:
        print(render_text(results[0][1]))
    else:
        for index, (label, reports) in enumerate(results):
            if index:
                print()
            print(f"== {label}")
            print(render_text(reports))
        print()
        print(
            f"total reports: {len(all_reports)} "
            f"(high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, "
            f"low={counts.get('low', 0)})"
        )

    if had_error:
        return 1
    if args.strict and all_reports:
        return 1
    return 0
