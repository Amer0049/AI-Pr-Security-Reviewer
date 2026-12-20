"""Core data models shared across the pipeline."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any

SEVERITY_ORDER = {"critical": 4, "high": 3, "medium": 2, "low": 1, "info": 0}
SEVERITIES = ("critical", "high", "medium", "low", "info")


def normalize_severity(value: Any, default: str = "medium") -> str:
    """Map scanner-specific severity labels onto the five canonical levels."""
    if value is None:
        return default
    if isinstance(value, (int, float)) or (
        isinstance(value, str) and value.replace(".", "", 1).isdigit()
    ):
        score = float(value)  # SARIF security-severity score
        if score >= 9.0:
            return "critical"
        if score >= 7.0:
            return "high"
        if score >= 4.0:
            return "medium"
        if score > 0:
            return "low"
        return "info"
    text = str(value).strip().lower()
    mapping = {
        "critical": "critical",
        "error": "high",
        "high": "high",
        "warning": "medium",
        "warn": "medium",
        "medium": "medium",
        "moderate": "medium",
        "low": "low",
        "note": "low",
        "info": "info",
        "informational": "info",
        "none": "info",
    }
    return mapping.get(text, default)


def max_severity(values: list[str]) -> str:
    if not values:
        return "none"
    return max(values, key=lambda s: SEVERITY_ORDER.get(s, -1))


@dataclass
class Finding:
    """A normalized static-analysis finding from any scanner."""

    rule_id: str
    message: str
    file: str
    line: int
    severity: str
    scanner: str
    cwe: str | None = None
    end_line: int | None = None
    snippet: str = ""
    category: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "rule_id": self.rule_id,
            "message": self.message,
            "file": self.file,
            "line": self.line,
            "severity": self.severity,
            "scanner": self.scanner,
            "cwe": self.cwe,
            "snippet": self.snippet,
        }


@dataclass
class TriagedFinding:
    """A finding after triage: deduplicated, classified and explained."""

    finding: Finding
    severity: str
    confidence: str
    category: str
    cwe: str
    cwe_name: str
    owasp: str
    title: str
    explanation: str
    impact: str
    remediation: str
    fix_before: str
    fix_after: str
    sources: list[str] = field(default_factory=list)
    rule_ids: list[str] = field(default_factory=list)
    triaged_by: str = "demo"
    likely_false_positive: bool = False

    @property
    def file(self) -> str:
        return self.finding.file

    @property
    def line(self) -> int:
        return self.finding.line

    def to_dict(self) -> dict[str, Any]:
        return {
            "title": self.title,
            "file": self.file,
            "line": self.line,
            "severity": self.severity,
            "confidence": self.confidence,
            "category": self.category,
            "cwe": self.cwe,
            "cwe_name": self.cwe_name,
            "owasp": self.owasp,
            "explanation": self.explanation,
            "impact": self.impact,
            "remediation": self.remediation,
            "fix_before": self.fix_before,
            "fix_after": self.fix_after,
            "sources": self.sources,
            "rule_ids": self.rule_ids,
            "triaged_by": self.triaged_by,
            "likely_false_positive": self.likely_false_positive,
            "message": self.finding.message,
        }
