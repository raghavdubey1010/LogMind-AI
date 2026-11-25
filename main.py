"""Command-line interface for LogMind AI."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from logmind.analyzer import analyze_entries
from logmind.anomaly_detector import detect_anomalies
from logmind.database import list_history, save_analysis
from logmind.monitor import monitor_file
from logmind.parser import parse_file
from logmind.recommendations import generate_recommendations
from logmind.report import write_report

PROJECT_DIR = Path(__file__).resolve().parent
DEFAULT_REPORTS = PROJECT_DIR / "reports"
DEFAULT_DATABASE = DEFAULT_REPORTS / "logmind_history.sqlite3"


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="logmind", description="Analyze local application and server logs.")
    commands = parser.add_subparsers(dest="command", required=True)

    analyze = commands.add_parser("analyze", help="Analyze one .log or .txt file and export a report.")
    analyze.add_argument("file", help="Path to a local .log or .txt file")
    analyze.add_argument("--format", choices=("json", "csv", "txt"), default="txt", help="Report format (default: txt)")
    analyze.add_argument("--reports-dir", type=Path, default=DEFAULT_REPORTS, help="Report output directory")
    analyze.add_argument("--db", type=Path, default=DEFAULT_DATABASE, help="SQLite history database path")

    history = commands.add_parser("history", help="Show recent local analysis history.")
    history.add_argument("--limit", type=int, default=20, help="Maximum number of records to show")
    history.add_argument("--db", type=Path, default=DEFAULT_DATABASE, help="SQLite history database path")

    monitor = commands.add_parser("monitor", help="Safely poll a local log for new warning/error lines.")
    monitor.add_argument("file", help="Path to a local .log or .txt file")
    monitor.add_argument("--interval", type=float, default=1.0, help="Polling interval in seconds (minimum: 0.1)")
    return parser


def _analyze(args: argparse.Namespace) -> int:
    parsed = parse_file(args.file)
    analysis = analyze_entries(Path(args.file).name, parsed)
    analysis["ml"] = detect_anomalies(parsed.entries)
    analysis["recommendations"] = generate_recommendations(analysis)
    report_path = write_report(analysis, args.reports_dir, args.format)
    record_id = save_analysis(args.db, analysis, report_path)

    print(f"Analyzed {parsed.total_lines} entries from {Path(args.file).name}")
    print(f"Severity counts: {analysis['summary']['severity_counts']}")
    print(f"Repeated issue groups: {len(analysis['issues'])}; rule-based flags: {len(analysis['rule_flags'])}")
    print(f"ML status: {analysis['ml']['status']} ({len(analysis['ml']['anomalies'])} unusual entries flagged)")
    print(f"Report: {report_path}")
    print(f"History record: {record_id}")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = _build_parser()
    args = parser.parse_args(argv)
    try:
        if args.command == "analyze":
            return _analyze(args)
        if args.command == "history":
            for item in list_history(args.db, args.limit):
                summary = item["summary"]["severity_counts"]
                print(f"#{item['id']} {item['analyzed_at']} {item['source_name']} entries={item['summary']['total_entries']} errors={summary['ERROR'] + summary['CRITICAL']} report={item['report_path']}")
            return 0
        if args.command == "monitor":
            monitor_file(args.file, args.interval)
            return 0
    except KeyboardInterrupt:
        print("\nMonitoring stopped.")
        return 0
    except (OSError, ValueError) as error:
        print(f"logmind: error: {error}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    raise SystemExit(main())