"""Tests for all supported report formats and SQLite history."""

import csv
import json
import tempfile
import unittest
from pathlib import Path

from logmind.analyzer import analyze_entries
from logmind.database import list_history, save_analysis
from logmind.parser import parse_file
from logmind.report import write_report


class ReportTests(unittest.TestCase):
    def test_exports_json_csv_txt_and_history(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            source = root / "example.log"
            source.write_text("2025-01-01 10:00:00 ERROR password=hunter2\n", encoding="utf-8")
            analysis = analyze_entries(str(source), parse_file(source))
            analysis["ml"] = {"status": "insufficient_data", "algorithm": "IsolationForest", "anomalies": [], "note": "small sample"}

            paths = [write_report(analysis, root / "reports", report_format) for report_format in ("json", "csv", "txt")]
            self.assertEqual(len({path.name for path in paths}), 3)
            json_document = json.loads(paths[0].read_text(encoding="utf-8"))
            self.assertNotIn("hunter2", paths[0].read_text(encoding="utf-8"))
            self.assertEqual(json_document["summary"]["severity_counts"]["ERROR"], 1)
            with paths[1].open(encoding="utf-8", newline="") as csv_file:
                csv_content = paths[1].read_text(encoding="utf-8")
                self.assertEqual(next(csv.DictReader(csv_file))["severity"], "ERROR")
            self.assertNotIn("hunter2", csv_content)
            text_content = paths[2].read_text(encoding="utf-8")
            self.assertIn("LogMind AI Analysis Report", text_content)
            self.assertNotIn("hunter2", text_content)

            database = root / "reports" / "history.sqlite3"
            record_id = save_analysis(database, analysis, paths[0])
            history = list_history(database)
            self.assertEqual(history[0]["id"], record_id)
            self.assertEqual(history[0]["source_name"], "example.log")


if __name__ == "__main__":
    unittest.main()