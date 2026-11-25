"""Parse common application log prefixes without assuming every line is valid."""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from pathlib import Path
from typing import Iterator

SEVERITIES = {"INFO", "DEBUG", "WARNING", "WARN", "ERROR", "CRITICAL", "FATAL"}
SEVERITY_ALIASES = {"WARN": "WARNING", "FATAL": "CRITICAL"}
MAX_LOG_BYTES = 250 * 1024 * 1024

_TIMESTAMP = re.compile(
    r"^(?P<value>\[?\d{4}[-/]\d{2}[-/]\d{2}[ T]\d{2}:\d{2}:\d{2}(?:[.,]\d+)?(?:Z|[+-]\d{2}:?\d{2})?\]?)"
)
_SEVERITY = re.compile(r"^\[?(?P<level>INFO|DEBUG|WARNING|WARN|ERROR|CRITICAL|FATAL)\]?(?=$|[\s:|-])", re.I)
_SECRET_PATTERNS = (
    re.compile(r"(?i)\b(password|passwd|pwd|token|api[_-]?key|secret)\s*[:=]\s*([^\s,;]+)"),
    re.compile(r"(?i)\b(authorization\s*:\s*bearer)\s+[^\s,;]+"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/-]+=*"),
)


@dataclass(frozen=True)
class LogEntry:
    """One safely parsed log line."""

    line_number: int
    timestamp: datetime | None
    severity: str
    message: str
    timestamp_malformed: bool = False


@dataclass(frozen=True)
class ParsedLog:
    """Entries plus parsing-quality counters for the complete input."""

    entries: list[LogEntry]
    total_lines: int
    malformed_timestamps: int
    unclassified_entries: int


def redact_secrets(text: str) -> str:
    """Mask common credential-like values before they can enter reports."""
    for pattern in _SECRET_PATTERNS:
        if pattern.groups == 2:
            text = pattern.sub(r"\1=[REDACTED]", text)
        else:
            text = pattern.sub(r"\1 [REDACTED]" if "authorization" in pattern.pattern.lower() else "Bearer [REDACTED]", text)
    return text


def _parse_timestamp(value: str) -> datetime | None:
    cleaned = value.strip("[]").replace(",", ".")
    if cleaned.endswith("Z"):
        cleaned = cleaned[:-1] + "+00:00"
    try:
        return datetime.fromisoformat(cleaned)
    except ValueError:
        return None


def parse_line(line: str, line_number: int) -> LogEntry:
    """Parse a line; return UNKNOWN severity and original text when unstructured."""
    content = line.rstrip("\r\n")
    timestamp: datetime | None = None
    timestamp_malformed = False
    timestamp_match = _TIMESTAMP.match(content)
    if timestamp_match:
        timestamp = _parse_timestamp(timestamp_match.group("value"))
        timestamp_malformed = timestamp is None
        content = content[timestamp_match.end():].lstrip(" :|-\t")

    severity_match = _SEVERITY.match(content)
    severity = "UNKNOWN"
    if severity_match:
        original_severity = severity_match.group("level").upper()
        severity = SEVERITY_ALIASES.get(original_severity, original_severity)
        content = content[severity_match.end():].lstrip(" :|-\t")

    return LogEntry(
        line_number=line_number,
        timestamp=timestamp,
        severity=severity,
        message=redact_secrets(content.strip()),
        timestamp_malformed=timestamp_malformed,
    )


def iter_log_lines(path: Path) -> Iterator[tuple[int, str]]:
    """Read text logs incrementally, tolerating undecodable bytes safely."""
    if path.suffix.lower() not in {".log", ".txt"}:
        raise ValueError("Only .log and .txt files are supported.")
    if not path.exists():
        raise FileNotFoundError(f"Log file does not exist: {path}")
    if not path.is_file():
        raise ValueError(f"Log path is not a file: {path}")
    if path.stat().st_size > MAX_LOG_BYTES:
        raise ValueError(f"Log file is larger than the 250 MiB safety limit: {path}")
    with path.open("r", encoding="utf-8", errors="replace") as log_file:
        for line_number, line in enumerate(log_file, start=1):
            yield line_number, line


def parse_file(path: str | Path) -> ParsedLog:
    """Parse a supported log file and report malformed/unclassified lines."""
    log_path = Path(path).expanduser()
    entries = [parse_line(line, line_number) for line_number, line in iter_log_lines(log_path)]
    if not entries:
        raise ValueError(f"Log file is empty: {log_path}")
    return ParsedLog(
        entries=entries,
        total_lines=len(entries),
        malformed_timestamps=sum(entry.timestamp_malformed for entry in entries),
        unclassified_entries=sum(entry.severity == "UNKNOWN" for entry in entries),
    )