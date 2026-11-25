"""Local SQLite persistence for lightweight analysis history."""

from __future__ import annotations

import json
import sqlite3
from contextlib import closing
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


def _connect(database_path: str | Path) -> sqlite3.Connection:
    path = Path(database_path)
    path.parent.mkdir(parents=True, exist_ok=True)
    connection = sqlite3.connect(path)
    connection.row_factory = sqlite3.Row
    connection.execute(
        """CREATE TABLE IF NOT EXISTS analyses (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            analyzed_at TEXT NOT NULL,
            source_name TEXT NOT NULL,
            report_path TEXT NOT NULL,
            summary_json TEXT NOT NULL
        )"""
    )
    return connection


def save_analysis(
    database_path: str | Path,
    analysis: dict[str, Any],
    report_path: str | Path,
    report_paths: dict[str, str | Path] | None = None,
) -> int:
    """Persist summary metadata only; log entries are not copied into history."""
    summary = {
        "summary": analysis["summary"],
        "issue_count": len(analysis["issues"]),
        "rule_flag_count": len(analysis["rule_flags"]),
        "ml_status": analysis["ml"]["status"],
    }
    if report_paths:
        summary["report_paths"] = {key: str(path) for key, path in report_paths.items()}
    with closing(_connect(database_path)) as connection:
        with connection:
            cursor = connection.execute(
                "INSERT INTO analyses (analyzed_at, source_name, report_path, summary_json) VALUES (?, ?, ?, ?)",
                (datetime.now(timezone.utc).isoformat(timespec="seconds"), Path(analysis["source"]).name, str(report_path), json.dumps(summary)),
            )
            return int(cursor.lastrowid)


def list_history(database_path: str | Path, limit: int = 20) -> list[dict[str, Any]]:
    """Return recent records, newest first."""
    if limit < 1:
        raise ValueError("History limit must be at least 1.")
    with closing(_connect(database_path)) as connection:
        rows = connection.execute(
            "SELECT id, analyzed_at, source_name, report_path, summary_json FROM analyses ORDER BY id DESC LIMIT ?",
            (limit,),
        ).fetchall()
    return [{
        "id": row["id"],
        "analyzed_at": row["analyzed_at"],
        "source_name": row["source_name"],
        "report_path": row["report_path"],
        **json.loads(row["summary_json"]),
    } for row in rows]