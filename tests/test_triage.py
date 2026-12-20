import json

import pytest
from conftest import EXAMPLES

from pr_secguard.builtin_scanner import scan_diff
from pr_secguard.diff_parser import parse_diff
from pr_secguard.models import Finding
from pr_secguard.scanners import parse_bandit, parse_sarif, parse_semgrep
from pr_secguard.triage import LLMConfig, categorize, deduplicate, scope_to_diff, triage


def _all_findings(sample_diff):
    files = parse_diff(sample_diff)
    findings = scan_diff(files)
    findings += parse_bandit(EXAMPLES / "sample_bandit.json")
    findings += parse_semgrep(EXAMPLES / "sample_semgrep.json")
    findings += parse_sarif(EXAMPLES / "sample_codeql.sarif")
    return files, findings


def test_scope_drops_findings_outside_the_diff(sample_diff):
    files, findings = _all_findings(sample_diff)
    scoped = scope_to_diff(findings, files)
    assert all(f.file != "app/legacy_jobs.py" for f in scoped)
    assert any(f.file == "app/legacy_jobs.py" for f in findings)


def test_deduplicate_merges_same_issue_across_scanners(sample_diff):
    files, findings = _all_findings(sample_diff)
    groups = deduplicate(scope_to_diff(findings, files))
    tls = [g for g in groups if g.primary.file == "app/config.py" and g.primary.line == 17]
    assert len(tls) == 1
    assert sorted({m.scanner for m in tls[0].members}) == ["bandit", "builtin", "sarif:codeql"]
    sql = [g for g in groups if g.primary.file == "app/auth.py" and g.primary.line == 15]
    assert sorted({m.scanner for m in sql[0].members}) == ["bandit", "builtin", "semgrep"]


def test_demo_triage_end_to_end(sample_diff):
    files, findings = _all_findings(sample_diff)
    result = triage(findings, files=files, provider="demo")
    assert result.provider_used == "demo"
    assert len(result.findings) == 8
    by_loc = {(t.file, t.line): t for t in result.findings}
    sql = by_loc[("app/auth.py", 15)]
    assert sql.cwe == "CWE-89" and sql.owasp.startswith("A03:2021")
    assert "?" in sql.fix_after  # parameterized query suggested
    pickle_finding = by_loc[("app/config.py", 13)]
    assert "json.loads" in pickle_finding.fix_after
    secret = by_loc[("app/auth.py", 10)]
    assert "os.environ" in secret.fix_after
    assert [reason for _, reason in result.suppressed] == ["placeholder credential in test/example code"]
    severities = [t.severity for t in result.findings]
    assert severities == sorted(severities, key=lambda s: -{"high": 3, "medium": 2}[s])


def test_inline_suppression_is_filtered():
    diff = "--- a/a.py\n+++ b/a.py\n@@ -1 +1,2 @@\n+x = 1\n+subprocess.run(cmd, shell=True)  # nosec\n"
    files = parse_diff(diff)
    result = triage(scan_diff(files), files=files, provider="demo")
    assert result.findings == []
    assert result.suppressed[0][1] == "suppressed inline by the developer"
    kept = triage(scan_diff(files), files=files, provider="demo", include_suppressed=True)
    assert len(kept.findings) == 1 and kept.findings[0].likely_false_positive


def test_categorize_uses_cwe_then_rule_hints():
    assert categorize(Finding("x", "", "a.py", 1, "high", "s", cwe="CWE-89")) == "sql-injection"
    assert categorize(Finding("B602", "subprocess", "a.py", 1, "high", "bandit")) == "command-injection"
    assert categorize(Finding("B506", "yaml", "a.py", 1, "medium", "bandit", cwe="CWE-20")) == "unsafe-deserialization"
    assert categorize(Finding("unknown", "nothing", "a.py", 1, "low", "s")) == "generic"


def test_auto_provider_falls_back_to_demo_without_key():
    cfg = LLMConfig.from_env("auto")
    assert cfg.provider == "demo"
    assert LLMConfig.from_env(None).provider == "demo"


def test_provider_env_configuration(monkeypatch):
    monkeypatch.setenv("LLM_API_KEY", "EXAMPLE_DUMMY_KEY_DO_NOT_USE")
    cfg = LLMConfig.from_env("auto")
    assert cfg.provider == "openai" and cfg.model == "gpt-4o-mini"
    cfg = LLMConfig.from_env("ollama", "mistral")
    assert cfg.provider == "ollama" and cfg.model == "mistral"
    with pytest.raises(ValueError):
        LLMConfig.from_env("not-a-provider")


def test_llm_enrichment_is_applied(sample_diff, monkeypatch):
    files, findings = _all_findings(sample_diff)

    def fake_llm(cfg, prompt):
        payload = json.loads(prompt.split("\n", 1)[1])
        assert "EXAMPLE_DUMMY_TOKEN_DO_NOT_USE" not in prompt  # secrets are redacted before leaving
        return json.dumps(
            {
                "findings": [
                    {
                        "id": i,
                        "severity": "critical" if item["cwe"] == "CWE-89" else item["scanner_severity"],
                        "confidence": "high",
                        "explanation": "LLM explanation",
                        "likely_false_positive": item["cwe"] == "CWE-79",
                    }
                    for i, item in enumerate(payload)
                ]
            }
        )

    monkeypatch.setattr("pr_secguard.triage.call_llm", fake_llm)
    result = triage(findings, files=files, llm_config=LLMConfig(provider="openai", api_key="EXAMPLE_DUMMY_KEY_DO_NOT_USE"))
    assert result.provider_used == "openai"
    sql = [t for t in result.findings if t.cwe == "CWE-89"][0]
    assert sql.severity == "critical" and sql.explanation == "LLM explanation" and sql.triaged_by == "openai"
    assert all(t.cwe != "CWE-79" for t in result.findings)  # LLM-marked false positive removed


def test_llm_failure_falls_back_to_demo(sample_diff, monkeypatch):
    files, findings = _all_findings(sample_diff)

    def broken(cfg, prompt):
        raise OSError("connection refused")

    monkeypatch.setattr("pr_secguard.triage.call_llm", broken)
    result = triage(findings, files=files, llm_config=LLMConfig(provider="ollama"))
    assert result.provider_used == "demo"
    assert len(result.findings) == 8
    assert "offline demo triage" in result.notes[0]
