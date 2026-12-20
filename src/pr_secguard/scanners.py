"""Parsers that normalize external scanner reports into Finding objects.

Supported inputs:
* Semgrep JSON (``semgrep --json``)
* Bandit JSON (``bandit -f json``)
* SARIF 2.1.0 (CodeQL, Semgrep ``--sarif``, Trivy, and most other SAST tools)
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

from .diff_parser import normalize_path
from .models import Finding, normalize_severity

_CWE_RE = re.compile(r"CWE-\d+", re.IGNORECASE)


def _first_cwe(value: Any) -> str | None:
    if value is None:
        return None
    if isinstance(value, list):
        for item in value:
            cwe = _first_cwe(item)
            if cwe:
                return cwe
        return None
    if isinstance(value, dict):
        return _first_cwe(value.get("id") or value.get("cwe"))
    m = _CWE_RE.search(str(value))
    if m:
        return m.group(0).upper()
    if str(value).strip().isdigit():
        return f"CWE-{str(value).strip()}"
    return None


def _load(path_or_data: str | Path | dict[str, Any] | list[Any]) -> Any:
    if isinstance(path_or_data, (dict, list)):
        return path_or_data
    return json.loads(Path(path_or_data).read_text(encoding="utf-8"))


def parse_semgrep(path_or_data: str | Path | dict[str, Any]) -> list[Finding]:
    data = _load(path_or_data)
    findings: list[Finding] = []
    for res in data.get("results", []) if isinstance(data, dict) else []:
        extra = res.get("extra", {}) or {}
        meta = extra.get("metadata", {}) or {}
        sev = normalize_severity(extra.get("severity"), "medium")
        findings.append(
            Finding(
                rule_id=str(res.get("check_id", "semgrep.unknown")),
                message=str(extra.get("message", "")).strip() or "Semgrep finding",
                file=normalize_path(str(res.get("path", ""))),
                line=int((res.get("start") or {}).get("line", 0) or 0),
                end_line=(res.get("end") or {}).get("line"),
                severity=sev,
                scanner="semgrep",
                cwe=_first_cwe(meta.get("cwe")),
                snippet=str(extra.get("lines", "") or "").strip()[:400],
            )
        )
    return findings


def parse_bandit(path_or_data: str | Path | dict[str, Any]) -> list[Finding]:
    data = _load(path_or_data)
    findings: list[Finding] = []
    for res in data.get("results", []) if isinstance(data, dict) else []:
        cwe = _first_cwe(res.get("issue_cwe"))
        snippet = str(res.get("code", "") or "")
        # Bandit "code" includes neighbouring lines prefixed with "N ".
        line_no = int(res.get("line_number", 0) or 0)
        for code_line in snippet.splitlines():
            m = re.match(r"^\s*(\d+)\s(.*)$", code_line)
            if m and int(m.group(1)) == line_no:
                snippet = m.group(2)
                break
        findings.append(
            Finding(
                rule_id=str(res.get("test_id", "bandit")),
                message=str(res.get("issue_text", "")).strip()
                or str(res.get("test_name", "Bandit finding")),
                file=normalize_path(str(res.get("filename", ""))),
                line=line_no,
                end_line=(res.get("line_range") or [None])[-1],
                severity=normalize_severity(res.get("issue_severity"), "medium"),
                scanner="bandit",
                cwe=cwe,
                snippet=snippet.strip()[:400],
            )
        )
    return findings


def _sarif_rule_index(run: dict[str, Any]) -> dict[str, dict[str, Any]]:
    index: dict[str, dict[str, Any]] = {}
    driver = (run.get("tool") or {}).get("driver") or {}
    rules = list(driver.get("rules") or [])
    for ext in (run.get("tool") or {}).get("extensions") or []:
        rules.extend(ext.get("rules") or [])
    for rule in rules:
        if "id" in rule:
            index[str(rule["id"])] = rule
    return index


def parse_sarif(path_or_data: str | Path | dict[str, Any]) -> list[Finding]:
    data = _load(path_or_data)
    findings: list[Finding] = []
    for run in data.get("runs", []) if isinstance(data, dict) else []:
        driver = (run.get("tool") or {}).get("driver") or {}
        tool_name = str(driver.get("name", "sarif")).lower()
        rules = _sarif_rule_index(run)
        for res in run.get("results", []) or []:
            rule_id = str(res.get("ruleId") or "")
            if not rule_id and isinstance(res.get("rule"), dict):
                rule_id = str(res["rule"].get("id", ""))
            rule = rules.get(rule_id, {})
            if not rule and isinstance(res.get("ruleIndex"), int):
                driver_rules = driver.get("rules") or []
                if 0 <= res["ruleIndex"] < len(driver_rules):
                    rule = driver_rules[res["ruleIndex"]]
                    rule_id = rule_id or str(rule.get("id", ""))
            props = {**(rule.get("properties") or {}), **(res.get("properties") or {})}
            if "security-severity" in props:
                severity = normalize_severity(props["security-severity"])
            elif props.get("problem.severity"):
                severity = normalize_severity(props["problem.severity"])
            else:
                level = res.get("level") or (rule.get("defaultConfiguration") or {}).get("level")
                severity = normalize_severity(level, "medium")

            cwe = _first_cwe(props.get("cwe"))
            if not cwe:
                tags = props.get("tags") or []
                cwe = _first_cwe([t for t in tags if "cwe" in str(t).lower()])
            if not cwe:
                for rel in rule.get("relationships") or []:
                    cwe = _first_cwe((rel.get("target") or {}).get("id"))
                    if cwe:
                        break

            message = res.get("message") or {}
            text = message.get("text") or message.get("markdown") or ""

            file_path, line, snippet = "", 0, ""
            locations = res.get("locations") or []
            if locations:
                phys = locations[0].get("physicalLocation") or {}
                file_path = normalize_path(str((phys.get("artifactLocation") or {}).get("uri", "")))
                region = phys.get("region") or {}
                line = int(region.get("startLine", 0) or 0)
                snippet = str((region.get("snippet") or {}).get("text", "") or "")

            findings.append(
                Finding(
                    rule_id=rule_id or "sarif.unknown",
                    message=str(text).strip()
                    or str((rule.get("shortDescription") or {}).get("text", "SARIF finding")),
                    file=file_path,
                    line=line,
                    severity=severity,
                    scanner=f"sarif:{tool_name}",
                    cwe=cwe,
                    snippet=snippet.strip()[:400],
                )
            )
    return findings


def detect_format(path: str | Path) -> str:
    """Best-effort detection of a report format from its content."""
    data = _load(path)
    if isinstance(data, dict):
        if "runs" in data or str(data.get("version", "")).startswith("2.1"):
            return "sarif"
        if "results" in data:
            results = data.get("results") or []
            if "metrics" in data or any("test_id" in r for r in results if isinstance(r, dict)):
                return "bandit"
            if "errors" in data or any("check_id" in r for r in results if isinstance(r, dict)):
                return "semgrep"
    raise ValueError(f"Unrecognized scanner report format: {path}")


PARSERS = {"semgrep": parse_semgrep, "bandit": parse_bandit, "sarif": parse_sarif}
