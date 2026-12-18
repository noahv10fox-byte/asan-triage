"""Command-line interface for asan-triage."""

from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from collections.abc import Sequence
from pathlib import Path

from . import __version__
from .gate import GateError, add_ci_options, build_sarif, emit_format, finalize, suppression_line
from .triage import Report, deduplicate_reports, parse_reports, render_text, report_to_dict

TOOL = "asan-triage"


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
    add_ci_options(parser, "exit with status 1 when at least one sanitizer report is found")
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

    records: list[dict[str, object]] = []
    owners: list[tuple[int, int]] = []
    for ri, (label, reports) in enumerate(results):
        for fi, report in enumerate(reports):
            records.append(
                {
                    "path": label,
                    "line": 1,
                    "code": report.kind,
                    "severity": report.severity,
                    "message": report.summary,
                }
            )
            owners.append((ri, fi))
    try:
        outcome = finalize(records, args, tool=TOOL, version=__version__)
    except GateError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 1
    filtered: list[tuple[str, list[Report]]] = []
    for ri, (label, reports) in enumerate(results):
        kept = [
            report
            for fi, report in enumerate(reports)
            if any(r == ri and f == fi for i, (r, f) in enumerate(owners) if i in outcome.kept_ids)
        ]
        filtered.append((label, kept))

    single = len(args.paths) == 1 and (args.paths[0] == "-" or Path(args.paths[0]).is_file())
    all_reports = [report for _, reports in filtered for report in reports]
    if args.dedup and not single:
        all_reports = deduplicate_reports(all_reports)
    counts = Counter(report.severity for report in all_reports)

    fmt = emit_format(args)
    if fmt == "sarif":
        print(
            json.dumps(
                build_sarif(
                    TOOL, __version__, outcome.kept, suppressed_count=len(outcome.suppressed)
                ),
                indent=2,
            )
        )
    elif fmt == "json":
        if single and len(filtered) == 1:
            payload: dict[str, object] = report_to_dict(filtered[0][1])
        else:
            payload = {
                "file_count": len(filtered),
                "report_count": len(all_reports),
                "counts": {
                    "high": counts.get("high", 0),
                    "medium": counts.get("medium", 0),
                    "low": counts.get("low", 0),
                },
                "files": [
                    {"path": label, **report_to_dict(reports)} for label, reports in filtered
                ],
            }
        if outcome.suppressed:
            payload["suppressed_count"] = len(outcome.suppressed)
        print(json.dumps(payload, indent=2))
    elif single and len(filtered) == 1:
        print(render_text(filtered[0][1]))
        if outcome.suppressed:
            print(suppression_line(outcome))
    else:
        for index, (label, reports) in enumerate(filtered):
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
        if outcome.suppressed:
            print(suppression_line(outcome))

    if had_error or outcome.should_fail():
        return 1
    return 0
