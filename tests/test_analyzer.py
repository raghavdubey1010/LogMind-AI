"""Tests for severity totals, issue grouping, and timestamp-based rules."""

import tempfile
import unittest
from pathlib import Path

from logmind.analyzer import analyze_entries, normalize_message
from logmind.parser import parse_file


class AnalyzerTests(unittest.TestCase):
    def test_counts_severity_and_groups_repeated_errors(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "repeat.log"
            path.write_text(
                "2025-01-01 10:00:00 ERROR request 123 failed\n"
                "2025-01-01 10:00:10 ERROR request 456 failed\n"
                "2025-01-01 10:00:20 INFO ready\n",
                encoding="utf-8",
            )
            analysis = analyze_entries(path.name, parse_file(path))
        self.assertEqual(analysis["summary"]["severity_counts"]["ERROR"], 2)
        self.assertEqual(analysis["summary"]["severity_counts"]["INFO"], 1)
        self.assertEqual(analysis["issues"][0]["count"], 2)
        self.assertEqual(analysis["rule_flags"][0]["type"], "repeated_error")

    def test_timestamp_data_detects_dense_window(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "burst.log"
            lines = [f"2025-01-01 10:00:{second:02d} ERROR failure {second}" for second in range(10)]
            lines.extend(["2025-01-01 11:00:00 INFO quiet", "2025-01-01 12:00:00 INFO quiet"])
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            analysis = analyze_entries(path.name, parse_file(path))
        self.assertTrue(analysis["time_analysis"]["available"])
        self.assertGreaterEqual(len(analysis["time_analysis"]["spikes"]), 1)
        self.assertEqual(analysis["time_analysis"]["spikes"][0]["error_count"], 10)

    def test_numeric_values_with_units_normalize_for_grouping(self):
        self.assertEqual(
            normalize_message("connection timed out after 3000ms"),
            normalize_message("connection timed out after 5000ms"),
        )

    def test_info_burst_is_not_reported_as_error_spike(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "traffic.log"
            lines = [f"2025-01-01 10:00:{second:02d} INFO request completed" for second in range(10)]
            lines.extend(["2025-01-01 11:00:00 INFO quiet", "2025-01-01 12:00:00 INFO quiet"])
            path.write_text("\n".join(lines) + "\n", encoding="utf-8")
            analysis = analyze_entries(path.name, parse_file(path))
        self.assertEqual(analysis["time_analysis"]["spikes"], [])

    def test_mixed_timezone_timestamps_do_not_crash(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "zones.log"
            path.write_text(
                "2025-01-01 10:00:00 ERROR local style\n"
                "2025-01-01T10:01:00+02:00 INFO offset style\n",
                encoding="utf-8",
            )
            analysis = analyze_entries(path.name, parse_file(path))
        self.assertTrue(analysis["time_analysis"]["available"])


if __name__ == "__main__":
    unittest.main()