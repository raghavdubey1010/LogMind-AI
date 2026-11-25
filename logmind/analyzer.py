"""Summarize parsed entries and detect repeated errors and time-window spikes."""

from __future__ import annotations

import re
from collections import Counter, defaultdict
from datetime import datetime, timezone
from statistics import median
from typing import Any

from logmind.parser import LogEntry, ParsedLog

_UUID = re.compile(r"\b[0-9a-f]{8}-[0-9a-f-]{27,}\b", re.I)
_IP = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_NUMBER = re.compile(r"\b\d+(?:\.\d+)?(?:ms|s|sec|secs|seconds|m|min|mins|minutes|h|hr|hrs|hours)?\b", re.I)
_QUOTED = re.compile(r"(['\"]).*?\1")


def normalize_message(message: str) -> str:
    """Normalize variable values so recurring issues can be grouped."""
    normalized = _QUOTED.sub("<value>", message.lower())
    normalized = _UUID.sub("<id>", normalized)
    normalized = _IP.sub("<ip>", normalized)
    normalized = _NUMBER.sub("<n>", normalized)
    return " ".join(normalized.split())


def _entry_data(entry: LogEntry) -> dict[str, Any]:
    return {
        "line_number": entry.line_number,
        "timestamp": entry.timestamp.isoformat() if entry.timestamp else None,
        "severity": entry.severity,
        "message": entry.message,
        "timestamp_malformed": entry.timestamp_malformed,
    }


def _time_analysis(entries: list[LogEntry]) -> dict[str, Any]:
    timestamped = [
        (entry, entry.timestamp.replace(tzinfo=timezone.utc) if entry.timestamp.tzinfo is None else entry.timestamp.astimezone(timezone.utc))
        for entry in entries if entry.timestamp is not None
    ]
    if not timestamped:
        return {"available": False, "window_minutes": 5, "spikes": [], "error_frequency_per_hour": None}

    timestamps = [timestamp for _, timestamp in timestamped]
    start, end = min(timestamps), max(timestamps)
    error_entries = [entry for entry, _ in timestamped if entry.severity in {"ERROR", "CRITICAL"}]
    elapsed_hours = max((end - start).total_seconds() / 3600, 1 / 60)
    activity_bins: set[datetime] = set()
    error_bins: dict[datetime, int] = defaultdict(int)
    bin_labels: dict[datetime, list[int]] = defaultdict(list)
    for entry, timestamp in timestamped:
        bucket = timestamp.replace(minute=(timestamp.minute // 5) * 5, second=0, microsecond=0)
        activity_bins.add(bucket)
        if entry.severity in {"ERROR", "CRITICAL"}:
            error_bins[bucket] += 1
            bin_labels[bucket].append(entry.line_number)

    values = [error_bins[bucket] for bucket in activity_bins]
    baseline = median(values)
    deviations = [abs(value - baseline) for value in values]
    mad = median(deviations)
    threshold = max(3, baseline + (3 * 1.4826 * mad))
    spikes = [
        {"window_start": bucket.isoformat(), "error_count": error_bins[bucket], "error_lines": bin_labels[bucket]}
        for bucket in sorted(activity_bins)
        for count in [error_bins[bucket]]
        if count >= threshold and count > baseline
    ]
    return {
        "available": True,
        "window_minutes": 5,
        "start": start.isoformat(),
        "end": end.isoformat(),
        "error_frequency_per_hour": round(len(error_entries) / elapsed_hours, 2),
        "spikes": spikes,
    }


def analyze_entries(source: str, parsed: ParsedLog) -> dict[str, Any]:
    """Create a report-ready analysis using rules only; ML is added separately."""
    severity_counts = Counter(entry.severity for entry in parsed.entries)
    groups: dict[str, list[LogEntry]] = defaultdict(list)
    for entry in parsed.entries:
        if entry.severity in {"ERROR", "CRITICAL"}:
            groups[normalize_message(entry.message)].append(entry)

    issues = []
    for normalized, grouped_entries in groups.items():
        issues.append({
            "fingerprint": normalized,
            "count": len(grouped_entries),
            "severities": dict(Counter(entry.severity for entry in grouped_entries)),
            "example": grouped_entries[0].message,
            "line_numbers": [entry.line_number for entry in grouped_entries[:20]],
        })
    issues.sort(key=lambda issue: (-issue["count"], issue["fingerprint"]))

    time_analysis = _time_analysis(parsed.entries)
    rule_flags = []
    for issue in issues:
        if issue["count"] >= 2:
            rule_flags.append({
                "type": "repeated_error",
                "reason": f"The normalized error appears {issue['count']} times.",
                "line_numbers": issue["line_numbers"],
                "fingerprint": issue["fingerprint"],
            })
    for spike in time_analysis["spikes"]:
        rule_flags.append({
            "type": "error_spike",
            "reason": f"{spike['error_count']} ERROR/CRITICAL entries occurred in one 5-minute window, above the observed baseline.",
            "line_numbers": spike["error_lines"],
            "window_start": spike["window_start"],
        })

    return {
        "source": str(source),
        "generated_at": datetime.now().astimezone().isoformat(timespec="seconds"),
        "summary": {
            "total_entries": parsed.total_lines,
            "malformed_timestamps": parsed.malformed_timestamps,
            "unclassified_entries": parsed.unclassified_entries,
            "severity_counts": {severity: severity_counts.get(severity, 0) for severity in (
                "CRITICAL", "ERROR", "WARNING", "INFO", "DEBUG", "UNKNOWN"
            )},
        },
        "issues": issues[:20],
        "time_analysis": time_analysis,
        "rule_flags": rule_flags,
        "ml": {"status": "not_run", "algorithm": "IsolationForest", "anomalies": [], "note": "ML analysis has not run."},
        "entries": [_entry_data(entry) for entry in parsed.entries],
    }