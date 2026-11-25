"""Generate conservative troubleshooting suggestions from observed log evidence."""

from __future__ import annotations

from typing import Any


def generate_recommendations(analysis: dict[str, Any]) -> list[dict[str, str]]:
    """Return deterministic hypotheses tied to counts and sanitized examples."""
    recommendations = []
    counts = analysis["summary"]["severity_counts"]
    error_total = counts["ERROR"] + counts["CRITICAL"]
    if error_total:
        recommendations.append({
            "evidence": f"Observed {error_total} ERROR/CRITICAL entries.",
            "hypothesis": "A request path or dependency may be failing; correlate these timestamps with deployment and service metrics.",
            "next_step": "Inspect the corresponding sanitized entries and adjacent upstream or database logs.",
        })
    for issue in analysis["issues"]:
        if issue["count"] > 1:
            recommendations.append({
                "evidence": f"Repeated {issue['count']} times; example: {issue['example']}",
                "hypothesis": "A shared code path or recurring input condition may be triggering this error.",
                "next_step": f"Review the application path associated with log lines {', '.join(map(str, issue['line_numbers'][:5]))}.",
            })
    for spike in analysis["time_analysis"]["spikes"]:
        recommendations.append({
            "evidence": f"Observed {spike['error_count']} ERROR/CRITICAL entries during the 5-minute window beginning {spike['window_start']}.",
            "hypothesis": "A short-lived workload increase or concentrated failure may explain this burst.",
            "next_step": "Compare the window with request volume, deployment events, and dependency health metrics.",
        })
    if counts["WARNING"]:
        recommendations.append({
            "evidence": f"Observed {counts['WARNING']} WARNING entries.",
            "hypothesis": "The warnings may indicate degraded behavior or configuration drift.",
            "next_step": "Review warning messages for a repeated pattern and check whether affected operations also produce errors.",
        })
    if not recommendations:
        recommendations.append({
            "evidence": "No ERROR, CRITICAL, WARNING, or rule-based anomaly evidence was observed.",
            "hypothesis": "This input does not provide evidence of an issue detectable by the current rules.",
            "next_step": "Confirm that the selected file covers the period and services you intended to inspect.",
        })
    return recommendations