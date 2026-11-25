"""Tests for monitoring only complete lines appended after launch."""

import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

from logmind.monitor import monitor_file


class MonitorTests(unittest.TestCase):
    def test_ignores_existing_lines_and_reports_appended_warning(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "service.log"
            path.write_text("2025-01-01 10:00:00 ERROR old failure\n", encoding="utf-8")
            output = []
            sleeps = 0

            def append_then_stop(_interval):
                nonlocal sleeps
                sleeps += 1
                if sleeps == 1:
                    with path.open("a", encoding="utf-8") as stream:
                        stream.write("2025-01-01 10:01:00 WARN new warning\n")
                else:
                    raise KeyboardInterrupt

            with patch("logmind.monitor.time.sleep", side_effect=append_then_stop):
                with self.assertRaises(KeyboardInterrupt):
                    monitor_file(path, output=output.append)

            self.assertFalse(any("old failure" in line for line in output))
            self.assertTrue(any("line 2 [WARNING] new warning" in line for line in output))

    def test_waits_for_a_preexisting_partial_line_to_finish(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "service.log"
            path.write_bytes(b"2025-01-01 10:00:00 ERROR old ")
            output = []
            sleeps = 0

            def finish_then_stop(_interval):
                nonlocal sleeps
                sleeps += 1
                if sleeps == 1:
                    with path.open("ab") as stream:
                        stream.write(b"failure\n")
                else:
                    raise KeyboardInterrupt

            with patch("logmind.monitor.time.sleep", side_effect=finish_then_stop):
                with self.assertRaises(KeyboardInterrupt):
                    monitor_file(path, output=output.append)

            self.assertTrue(any("line 1 [ERROR] old failure" in line for line in output))


if __name__ == "__main__":
    unittest.main()
