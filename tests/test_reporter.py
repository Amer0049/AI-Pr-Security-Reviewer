import json

from pr_secguard.builtin_scanner import scan_diff
from pr_secguard.diff_parser import parse_diff
from pr_secguard.reporter import MARKER, render_json, render_markdown, render_sarif
from pr_secguard.triage import TriageResult, triage


def _result(sample_diff):
    files = parse_diff(sample_diff)
    return triage(scan_diff(files), files=files, provider="demo")


def test_markdown_contains_marker_tables_and_fixes(sample_diff):
    md = render_markdown(_result(sample_diff))
    assert md.startswith(MARKER)
    assert "| Severity | Count |" in md
    assert "CWE-89" in md and "A03:2021" in md
    assert "<details>" in md and "**After**" in md
    assert "offline demo triage" in md


def test_markdown_for_clean_pr():
    md = render_markdown(TriageResult(findings=[], suppressed=[], provider_used="demo", notes=[]))
    assert "No security issues found" in md


def test_json_report_structure(sample_diff):
    data = json.loads(render_json(_result(sample_diff)))
    assert data["tool"] == "pr-secguard"
    assert data["summary"]["total"] == len(data["findings"]) == 8
    assert {"title", "severity", "cwe", "owasp", "remediation", "fix_after"} <= set(data["findings"][0])


def test_sarif_output_is_valid_2_1_0(sample_diff):
    doc = json.loads(render_sarif(_result(sample_diff)))
    assert doc["version"] == "2.1.0"
    run = doc["runs"][0]
    assert run["tool"]["driver"]["name"] == "pr-secguard"
    rule_ids = {r["id"] for r in run["tool"]["driver"]["rules"]}
    assert len(run["results"]) == 8
    for res in run["results"]:
        assert res["ruleId"] in rule_ids
        assert res["level"] in {"error", "warning", "note"}
        loc = res["locations"][0]["physicalLocation"]
        assert loc["artifactLocation"]["uri"] and loc["region"]["startLine"] >= 1
    for rule in run["tool"]["driver"]["rules"]:
        assert float(rule["properties"]["security-severity"]) >= 0
