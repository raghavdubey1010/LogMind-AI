"""Read-only polling monitor that scans existing lines and follows appends."""

from __future__ import annotations

import time
from pathlib import Path
from typing import Callable

from logmind.parser import parse_line


def monitor_file(path: str | Path, interval: float = 1.0, output: Callable[[str], None] = print) -> None:
    """Poll a local file and print sanitized warning/error entries as they arrive."""
    log_path = Path(path).expanduser()
    if log_path.suffix.lower() not in {".log", ".txt"}:
        raise ValueError("Only .log and .txt files are supported.")
    if not log_path.is_file():
        raise FileNotFoundError(f"Log file does not exist: {log_path}")
    if interval < 0.1:
        raise ValueError("Monitor interval must be at least 0.1 seconds.")

    output(f"Monitoring {log_path.name} (ignoring existing complete lines; read-only polling every {interval:g}s). Press Ctrl+C to stop.")
    position = 0
    line_number = 0
    # Start at the current end of the file so monitoring reports entries
    # appended after launch, rather than replaying the whole log.
    pending = b""
    with log_path.open("rb") as log_file:
        while True:
            raw_line = log_file.readline()
            if not raw_line:
                break
            position = log_file.tell()
            if raw_line.endswith((b"\n", b"\r")):
                line_number += 1
            else:
                pending = raw_line
        while True:
            size = log_path.stat().st_size
            if size < position:
                log_file.seek(0)
                position = 0
                line_number = 0
                pending = b""
                output("Detected file truncation; monitoring from the beginning.")
            log_file.seek(position)
            while True:
                raw_line = log_file.readline()
                if not raw_line:
                    break
                position = log_file.tell()
                raw_line = pending + raw_line
                if not raw_line.endswith((b"\n", b"\r")):
                    pending = raw_line
                    break
                pending = b""
                line_number += 1
                entry = parse_line(raw_line.decode("utf-8", errors="replace"), line_number)
                if entry.severity in {"WARNING", "ERROR", "CRITICAL"}:
                    output(f"line {line_number} [{entry.severity}] {entry.message}")
            time.sleep(interval)
