"""Export sanitized analyses to unique JSON, CSV, or readable text files."""

from __future__ import annotations

import csv
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from logmind.recommendations import generate_recommendations


def _report_name(source: str, report_format: str) -> str:
    stem = re.sub(r"[^A-Za-z0-9._-]+", "_", Path(source).stem).strip("._") or "log"
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return f"{stem}_{stamp}_{uuid.uuid4().hex[:8]}.{report_format}"


def _write_text(analysis: dict[str, Any], path: Path) -> None:
    summary = analysis["summary"]
    with path.open("x", encoding="utf-8", newline="") as output:
        output.write("LogMind AI Analysis Report\n")
        output.write(f"Source: {Path(analysis['source']).name}\n")
        output.write(f"Generated: {analysis['generated_at']}\n\n")
        output.write(f"Entries: {summary['total_entries']} | Malformed timestamps: {summary['malformed_timestamps']} | Unclassified: {summary['unclassified_entries']}\n")
        output.write("Severity counts:\n")
        for severity, count in summary["severity_counts"].items():
            output.write(f"  {severity}: {count}\n")
        output.write("\nRepeated issues:\n")
        if analysis["issues"]:
            for issue in analysis["issues"]:
                output.write(f"  {issue['count']}x {issue['example']} (lines {', '.join(map(str, issue['line_numbers']))})\n")
        else:
            output.write("  None observed\n")
        output.write("\nRule-based flags:\n")
        for flag in analysis["rule_flags"]:
            output.write(f"  [{flag['type']}] {flag['reason']} Lines: {', '.join(map(str, flag['line_numbers']))}\n")
        if not analysis["rule_flags"]:
            output.write("  None observed\n")
        ml = analysis["ml"]
        output.write(f"\nMachine learning ({ml['algorithm']}): {ml['status']}\n")
        output.write(f"  {ml['note']}\n")
        if ml["anomalies"]:
            output.write("  Flagged lines: " + ", ".join(str(item["line_number"]) for item in ml["anomalies"]) + "\n")
        output.write("\nRecommendations (hypotheses, not confirmed causes):\n")
        for item in generate_recommendations(analysis):
            output.write(f"  Evidence: {item['evidence']}\n  Hypothesis: {item['hypothesis']}\n  Next step: {item['next_step']}\n\n")


def write_report(analysis: dict[str, Any], reports_dir: str | Path, report_format: str) -> Path:
    """Write one report without replacing any pre-existing file."""
    if report_format not in {"json", "csv", "txt"}:
        raise ValueError("Report format must be json, csv, or txt.")
    directory = Path(reports_dir)
    directory.mkdir(parents=True, exist_ok=True)
    path = directory / _report_name(analysis["source"], report_format)

    if report_format == "json":
        document = {**analysis, "recommendations": generate_recommendations(analysis)}
        with path.open("x", encoding="utf-8") as output:
            json.dump(document, output, indent=2, ensure_ascii=False)
            output.write("\n")
    elif report_format == "csv":
        fields = ["line_number", "timestamp", "severity", "message", "timestamp_malformed", "ml_anomaly", "ml_score"]
        anomalies = {item["line_number"]: item["score"] for item in analysis["ml"]["anomalies"]}
        with path.open("x", encoding="utf-8", newline="") as output:
            writer = csv.DictWriter(output, fieldnames=fields)
            writer.writeheader()
            for entry in analysis["entries"]:
                writer.writerow({
                    **entry,
                    "ml_anomaly": entry["line_number"] in anomalies,
                    "ml_score": anomalies.get(entry["line_number"], ""),
                })
    else:
        _write_text(analysis, path)
    return path