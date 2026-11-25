"""Unsupervised anomaly detection, reported separately from deterministic rules."""

from __future__ import annotations

from collections import Counter
from datetime import datetime, timezone
from typing import Any

from logmind.analyzer import normalize_message
from logmind.parser import LogEntry

_SEVERITY_FEATURE = {"DEBUG": 0, "INFO": 1, "UNKNOWN": 1, "WARNING": 2, "ERROR": 3, "CRITICAL": 4}


def _window_start(timestamp: datetime) -> datetime:
    """Use a consistent UTC bucket for naive and timezone-aware timestamps."""
    normalized = timestamp.replace(tzinfo=timezone.utc) if timestamp.tzinfo is None else timestamp.astimezone(timezone.utc)
    return normalized.replace(minute=(normalized.minute // 5) * 5, second=0, microsecond=0)


def detect_anomalies(entries: list[LogEntry], minimum_entries: int = 10) -> dict[str, Any]:
    """Fit Isolation Forest to severity, message-frequency, and time-window features."""
    if len(entries) < minimum_entries:
        return {
            "status": "insufficient_data",
            "algorithm": "IsolationForest",
            "anomalies": [],
            "note": f"At least {minimum_entries} entries are required; received {len(entries)}.",
        }

    try:
        from sklearn.ensemble import IsolationForest
    except ImportError:
        return {
            "status": "unavailable",
            "algorithm": "IsolationForest",
            "anomalies": [],
            "note": "scikit-learn is not installed; install the requirements to enable ML analysis.",
        }

    message_counts = Counter(normalize_message(entry.message) for entry in entries)
    known_timestamps = [entry.timestamp for entry in entries if entry.timestamp is not None]
    window_counts: Counter[datetime] = Counter()
    for timestamp in known_timestamps:
        window_counts[_window_start(timestamp)] += 1

    features = []
    for entry in entries:
        if entry.timestamp is None:
            window_count = 0
        else:
            window_count = window_counts[_window_start(entry.timestamp)]
        features.append([
            _SEVERITY_FEATURE.get(entry.severity, 1),
            message_counts[normalize_message(entry.message)],
            window_count,
        ])

    model = IsolationForest(contamination="auto", random_state=42, n_estimators=100)
    predictions = model.fit_predict(features)
    scores = model.decision_function(features)
    anomalies = [
        {"line_number": entry.line_number, "score": round(float(score), 6), "message": entry.message}
        for entry, prediction, score in zip(entries, predictions, scores)
        if prediction == -1
    ]
    anomalies.sort(key=lambda anomaly: anomaly["score"])
    return {
        "status": "completed",
        "algorithm": "IsolationForest",
        "anomalies": anomalies,
        "note": "Unsupervised scores rank unusual feature combinations; they are not proof of a fault or root cause.",
    }