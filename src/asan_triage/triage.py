"""Parse AddressSanitizer, LeakSanitizer, UBSan and related text reports."""

from __future__ import annotations

import hashlib
import re
from collections import Counter
from dataclasses import dataclass, field
from typing import Any

HEADER_RE = re.compile(
    r"^==(?P<pid>\d+)==(?:ERROR|WARNING): (?P<sanitizer>[A-Za-z]+Sanitizer): (?P<rest>.*)$"
)
BARE_HEADER_RE = re.compile(
    r"^(?:WARNING: |ERROR: )?(?P<sanitizer>ThreadSanitizer|MemorySanitizer|LeakSanitizer): "
    r"(?P<rest>.*)$"
)
UBSAN_RE = re.compile(r"^(?P<location>[^:\n]+:\d+(?::\d+)?): runtime error: (?P<message>.+)$")
ACCESS_RE = re.compile(
    r"^\s*(?P<op>READ|WRITE) of size (?P<size>\d+) at (?P<address>0x[0-9a-fA-F]+)"
    r" thread (?P<thread>T\d+)\s*$"
)
FRAME_RE = re.compile(
    r"^\s*#(?P<index>\d+)\s+0x[0-9a-fA-F]+\s+in\s+(?P<func>\S+)(?:\s+(?P<loc>.+?))?\s*$"
)
REGION_RE = re.compile(r"^(?P<address>0x[0-9a-fA-F]+) is located (?P<detail>.+)$")
LEAK_RE = re.compile(
    r"^(?P<leak_kind>Direct|Indirect) leak of (?P<bytes>\d+) byte\(s\) in "
    r"(?P<objects>\d+) object\(s\)"
)
SEVERITY_BY_SANITIZER = {
    "AddressSanitizer": "high",
    "HWAddressSanitizer": "high",
    "ThreadSanitizer": "medium",
    "MemorySanitizer": "medium",
    "LeakSanitizer": "medium",
    "UndefinedBehaviorSanitizer": "medium",
}


@dataclass
class Frame:
    index: int
    function: str
    location: str | None = None


@dataclass
class Report:
    sanitizer: str
    kind: str
    severity: str
    pid: int | None = None
    access_op: str | None = None
    access_size: int | None = None
    access_address: str | None = None
    thread: str | None = None
    summary: str = ""
    location: str | None = None
    context: str | None = None
    leak_bytes: int | None = None
    leak_objects: int | None = None
    frames: list[Frame] = field(default_factory=list)
    allocation_frames: list[Frame] = field(default_factory=list)
    free_frames: list[Frame] = field(default_factory=list)
    occurrences: int = 1

    @property
    def fingerprint(self) -> str:
        top = self.frames[0] if self.frames else None
        parts = [
            self.sanitizer,
            self.kind,
            top.function if top else "",
            top.location if top and top.location else "",
            self.location or "",
        ]
        return hashlib.sha1("\x00".join(parts).encode("utf-8")).hexdigest()[:12]


def _severity(sanitizer: str, kind: str) -> str:
    if sanitizer in SEVERITY_BY_SANITIZER:
        return SEVERITY_BY_SANITIZER[sanitizer]
    if kind == "memory-leak":
        return "medium"
    return "low"


def _kind_from_header(rest: str) -> str:
    if "detected memory leaks" in rest:
        return "memory-leak"
    for marker in (" on unknown address ", " on address ", " at pc "):
        if marker in rest:
            return rest.split(marker, 1)[0].strip() or "unknown-error"
    return rest.strip() or "unknown-error"


def _frame_to_dict(frame: Frame) -> dict[str, Any]:
    return {
        "index": frame.index,
        "function": frame.function,
        "location": frame.location,
    }


def _report_to_dict(report: Report) -> dict[str, Any]:
    access: dict[str, Any] | None = None
    if report.access_op is not None:
        access = {
            "op": report.access_op,
            "size": report.access_size,
            "address": report.access_address,
            "thread": report.thread,
        }
    return {
        "sanitizer": report.sanitizer,
        "kind": report.kind,
        "severity": report.severity,
        "pid": report.pid,
        "fingerprint": report.fingerprint,
        "occurrences": report.occurrences,
        "access": access,
        "summary": report.summary,
        "location": report.location,
        "context": report.context,
        "leak_bytes": report.leak_bytes,
        "leak_objects": report.leak_objects,
        "top_frame": _frame_to_dict(report.frames[0]) if report.frames else None,
        "allocation_site": (
            _frame_to_dict(report.allocation_frames[0]) if report.allocation_frames else None
        ),
        "free_site": (_frame_to_dict(report.free_frames[0]) if report.free_frames else None),
        "frames": [_frame_to_dict(frame) for frame in report.frames],
        "allocation_frames": [_frame_to_dict(frame) for frame in report.allocation_frames],
        "free_frames": [_frame_to_dict(frame) for frame in report.free_frames],
    }


def deduplicate_reports(reports: list[Report]) -> list[Report]:
    """Merge reports with the same fingerprint, keeping first-seen order."""

    merged: dict[str, Report] = {}
    order: list[str] = []
    for report in reports:
        key = report.fingerprint
        existing = merged.get(key)
        if existing is None:
            merged[key] = report
            order.append(key)
        else:
            existing.occurrences += report.occurrences
    return [merged[key] for key in order]


def report_to_dict(reports: list[Report]) -> dict[str, Any]:
    counts = Counter(report.severity for report in reports)
    return {
        "report_count": len(reports),
        "counts": {
            "high": counts.get("high", 0),
            "medium": counts.get("medium", 0),
            "low": counts.get("low", 0),
        },
        "reports": [_report_to_dict(report) for report in reports],
    }


def _frame_text(frame: Frame) -> str:
    if frame.location:
        return f"#{frame.index} {frame.function} at {frame.location}"
    return f"#{frame.index} {frame.function}"


def render_text(reports: list[Report]) -> str:
    if not reports:
        return "no sanitizer reports found"
    counts = Counter(report.severity for report in reports)
    lines = [
        f"reports: {len(reports)} "
        f"(high={counts.get('high', 0)}, medium={counts.get('medium', 0)}, "
        f"low={counts.get('low', 0)})"
    ]
    for number, report in enumerate(reports, start=1):
        suffix = f" x{report.occurrences}" if report.occurrences > 1 else ""
        lines.append(f"{number}. [{report.severity}] {report.kind} ({report.sanitizer}){suffix}")
        if report.access_op is not None:
            lines.append(
                f"   access: {report.access_op} {report.access_size} bytes at "
                f"{report.access_address} (thread {report.thread or 'unknown'})"
            )
        if report.leak_bytes is not None:
            lines.append(f"   leak: {report.leak_bytes} bytes in {report.leak_objects} object(s)")
        lines.append(f"   summary: {report.summary}")
        if report.location:
            lines.append(f"   location: {report.location}")
        if report.context:
            lines.append(f"   context: {report.context}")
        if report.frames:
            lines.append(f"   top frame: {_frame_text(report.frames[0])}")
        if report.allocation_frames:
            lines.append(f"   allocation site: {_frame_text(report.allocation_frames[0])}")
        if report.free_frames:
            lines.append(f"   free site: {_frame_text(report.free_frames[0])}")
    return "\n".join(lines)


def parse_reports(text: str) -> list[Report]:
    """Extract sanitizer reports from a combined log or single report."""

    reports: list[Report] = []
    mode = "frames"

    for raw_line in text.splitlines():
        line = raw_line.rstrip()
        header = HEADER_RE.match(line)
        if header:
            rest = header.group("rest").strip()
            kind = _kind_from_header(rest)
            sanitizer = header.group("sanitizer")
            reports.append(
                Report(
                    sanitizer=sanitizer,
                    kind=kind,
                    severity=_severity(sanitizer, kind),
                    pid=int(header.group("pid")),
                    summary=f"{sanitizer}: {kind}",
                )
            )
            mode = "frames"
            continue

        bare = BARE_HEADER_RE.match(line)
        if bare and not line.startswith("SUMMARY:"):
            rest = bare.group("rest").strip()
            sanitizer = bare.group("sanitizer")
            kind = _kind_from_header(rest)
            if not rest or rest.startswith("data race") or rest.startswith("use-of-uninitialized"):
                kind = rest or kind
            reports.append(
                Report(
                    sanitizer=sanitizer,
                    kind=kind,
                    severity=_severity(sanitizer, kind),
                    summary=f"{sanitizer}: {kind}",
                )
            )
            mode = "frames"
            continue

        ubsan = UBSAN_RE.match(line)
        if ubsan:
            message = ubsan.group("message").strip()
            reports.append(
                Report(
                    sanitizer="UndefinedBehaviorSanitizer",
                    kind="runtime-error",
                    severity="medium",
                    summary=message,
                    location=ubsan.group("location"),
                )
            )
            mode = "frames"
            continue

        if line.startswith("SUMMARY: ") and reports:
            reports[-1].summary = line[len("SUMMARY: ") :].strip()
            mode = "ignore"
            continue

        if not reports:
            continue

        report = reports[-1]
        if "allocated by thread" in line or "previously allocated by thread" in line:
            mode = "allocation"
            continue
        if "freed by thread" in line:
            mode = "free"
            continue
        if "created by" in line:
            mode = "ignore"
            continue

        access = ACCESS_RE.match(line)
        if access and report.access_op is None:
            report.access_op = access.group("op")
            report.access_size = int(access.group("size"))
            report.access_address = access.group("address")
            report.thread = access.group("thread")
            continue

        region = REGION_RE.match(line)
        if region:
            report.context = line
            continue
        leak = LEAK_RE.match(line)
        if leak:
            report.context = line
            report.leak_bytes = (report.leak_bytes or 0) + int(leak.group("bytes"))
            report.leak_objects = (report.leak_objects or 0) + int(leak.group("objects"))
            mode = "frames"
            continue

        frame = FRAME_RE.match(line)
        if frame and mode != "ignore":
            parsed = Frame(
                index=int(frame.group("index")),
                function=frame.group("func"),
                location=frame.group("loc"),
            )
            if mode == "allocation":
                report.allocation_frames.append(parsed)
            elif mode == "free":
                report.free_frames.append(parsed)
            else:
                report.frames.append(parsed)

    return reports
