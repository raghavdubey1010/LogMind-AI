"""Tests for safe behavior on small ML datasets."""

import unittest

from logmind.anomaly_detector import detect_anomalies
from logmind.parser import parse_line


class AnomalyDetectorTests(unittest.TestCase):
    def test_empty_and_malformed_entries_are_safe(self):
        empty_result = detect_anomalies([])
        self.assertEqual(empty_result["status"], "insufficient_data")

        malformed_entries = [parse_line(f"malformed entry {index}", index) for index in range(1, 11)]
        malformed_result = detect_anomalies(malformed_entries)
        self.assertEqual(malformed_result["status"], "completed")
        self.assertIsInstance(malformed_result["anomalies"], list)

    def test_insufficient_data_skips_model(self):
        entries = [parse_line("INFO startup", 1), parse_line("ERROR unavailable", 2)]
        result = detect_anomalies(entries)
        self.assertEqual(result["status"], "insufficient_data")
        self.assertEqual(result["anomalies"], [])
        self.assertIn("At least 10", result["note"])

    def test_sufficient_data_returns_consistent_isolation_forest_results(self):
        entries = [
            parse_line(f"2025-01-01 10:{index // 60:02d}:{index % 60:02d} INFO routine event", index + 1)
            for index in range(19)
        ]
        entries.append(parse_line("2025-01-01 11:00:00 CRITICAL unusual failure", 20))
        result = detect_anomalies(entries)
        self.assertEqual(result["status"], "completed")
        self.assertTrue(all(item["line_number"] in range(1, 21) for item in result["anomalies"]))
        self.assertEqual(
            [item["score"] for item in result["anomalies"]],
            sorted(item["score"] for item in result["anomalies"]),
        )
        self.assertIn("not proof", result["note"])

    def test_mixed_timezone_entries_are_supported(self):
        entries = [
            parse_line(f"2025-01-01 10:{index // 60:02d}:{index % 60:02d} INFO routine", index + 1)
            for index in range(9)
        ]
        entries.append(parse_line("2025-01-01T12:00:00+02:00 INFO routine", 10))
        result = detect_anomalies(entries)
        self.assertEqual(result["status"], "completed")


if __name__ == "__main__":
    unittest.main()