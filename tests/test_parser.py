"""Tests for robust, defensive log parsing."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from logmind.parser import parse_file, parse_line


class ParserTests(unittest.TestCase):
    def test_parses_timestamp_and_severity_aliases(self):
        entry = parse_line("2025-02-01 10:15:00 WARN cache is slow", 1)
        self.assertEqual(entry.severity, "WARNING")
        self.assertEqual(entry.timestamp.isoformat(), "2025-02-01T10:15:00")
        self.assertEqual(entry.message, "cache is slow")

    def test_parses_bracketed_severity(self):
        entry = parse_line("[ERROR] request failed", 1)
        self.assertEqual(entry.severity, "ERROR")
        self.assertEqual(entry.message, "request failed")

    def test_unstructured_line_is_preserved_and_unclassified(self):
        entry = parse_line("odd line with no known prefix", 4)
        self.assertEqual(entry.severity, "UNKNOWN")
        self.assertEqual(entry.message, "odd line with no known prefix")

    def test_credentials_are_redacted(self):
        entry = parse_line("ERROR login failed password=hunter2", 1)
        self.assertNotIn("hunter2", entry.message)
        self.assertIn("[REDACTED]", entry.message)

    def test_empty_and_missing_files_are_reported(self):
        with tempfile.TemporaryDirectory() as directory:
            empty_path = Path(directory) / "empty.log"
            empty_path.touch()
            with self.assertRaisesRegex(ValueError, "empty"):
                parse_file(empty_path)
            with self.assertRaises(FileNotFoundError):
                parse_file(Path(directory) / "missing.log")

    def test_malformed_timestamp_is_counted(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "malformed.txt"
            path.write_text("2025-99-99 10:00:00 ERROR bad date\nplain line\n", encoding="utf-8")
            parsed = parse_file(path)
            self.assertEqual(parsed.malformed_timestamps, 1)
            self.assertEqual(parsed.unclassified_entries, 1)

    def test_file_size_limit_is_enforced(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "large.log"
            path.write_text("1234", encoding="utf-8")
            with patch("logmind.parser.MAX_LOG_BYTES", 3):
                with self.assertRaisesRegex(ValueError, "safety limit"):
                    parse_file(path)


if __name__ == "__main__":
    unittest.main()