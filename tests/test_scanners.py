import json

from conftest import EXAMPLES

from pr_secguard.builtin_scanner import scan_diff
from pr_secguard.diff_parser import parse_diff
from pr_secguard.models import normalize_severity
from pr_secguard.scanners import detect_format, parse_bandit, parse_sarif, parse_semgrep


def _rules(findings):
    return {(f.file, f.line): f for f in findings}


def test_builtin_detects_common_issues_on_added_lines(sample_diff):
    found = _rules(scan_diff(parse_diff(sample_diff)))
    assert found[("app/auth.py", 10)].category == "hardcoded-secret"
    assert found[("app/auth.py", 15)].category == "sql-injection"
    assert found[("app/auth.py", 20)].category == "weak-crypto"
    assert found[("app/auth.py", 24)].category == "command-injection"
    assert found[("app/config.py", 9)].category == "unsafe-deserialization"
    assert found[("app/config.py", 13)].category == "unsafe-deserialization"
    assert found[("app/config.py", 17)].category == "tls-verification-disabled"
    assert found[("static/search.js", 8)].category == "xss"


def test_builtin_ignores_comments_and_unchanged_lines():
    diff = (
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1,3 +1,4 @@\n"
        " import os\n"
        "+# subprocess.run(cmd, shell=True) in a comment\n"
        " os.system('unchanged legacy call')\n"
        "+eval(user_input)\n"
    )
    findings = scan_diff(parse_diff(diff))
    assert [(f.line, f.rule_id) for f in findings] == [(4, "PSG030")]


def test_builtin_allows_safe_yaml_loader():
    diff = "--- a/c.py\n+++ b/c.py\n@@ -1 +1,2 @@\n+import yaml\n+cfg = yaml.load(raw, Loader=yaml.SafeLoader)\n"
    assert scan_diff(parse_diff(diff)) == []


def test_builtin_detects_provider_tokens_and_eval_variants():
    diff = (
        "--- /dev/null\n+++ b/settings.py\n@@ -0,0 +1,3 @@\n"
        '+AWS_KEY = "AKIA' + "A" * 16 + '"\n'
        "+value = eval(expr)\n"
        '+password = os.environ["DB_PASSWORD"]\n'
    )
    cats = sorted(f.category for f in scan_diff(parse_diff(diff)))
    assert cats == ["code-injection", "hardcoded-secret"]
    token = [f for f in scan_diff(parse_diff(diff)) if f.rule_id == "PSG002"][0]
    assert token.severity == "critical"


def test_parse_bandit_report():
    findings = parse_bandit(EXAMPLES / "sample_bandit.json")
    by_rule = {f.rule_id: f for f in findings}
    assert by_rule["B608"].file == "app/auth.py"
    assert by_rule["B608"].line == 15
    assert by_rule["B608"].cwe == "CWE-89"
    assert by_rule["B506"].file == "app/config.py"  # "./" prefix stripped
    assert by_rule["B324"].severity == "high"
    assert by_rule["B602"].snippet == 'subprocess.run("generate-report " + report_name, shell=True)'
    assert all(f.scanner == "bandit" for f in findings)


def test_parse_semgrep_report():
    findings = parse_semgrep(EXAMPLES / "sample_semgrep.json")
    assert len(findings) == 2
    sql = [f for f in findings if f.file == "app/auth.py"][0]
    assert sql.line == 15 and sql.severity == "high" and sql.cwe == "CWE-89"
    xss = [f for f in findings if f.file == "static/search.js"][0]
    assert xss.cwe == "CWE-79" and xss.scanner == "semgrep"


def test_parse_sarif_report():
    findings = parse_sarif(EXAMPLES / "sample_codeql.sarif")
    assert len(findings) == 1
    f = findings[0]
    assert f.file == "app/config.py" and f.line == 17
    assert f.severity == "high"  # from security-severity 7.5
    assert f.cwe == "CWE-295"
    assert f.scanner == "sarif:codeql"


def test_parse_sarif_with_rule_index_and_level():
    doc = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "ExampleTool", "rules": [{"id": "R1", "defaultConfiguration": {"level": "warning"}}]}},
                "results": [
                    {
                        "ruleIndex": 0,
                        "message": {"text": "Something"},
                        "locations": [{"physicalLocation": {"artifactLocation": {"uri": "a.py"}, "region": {"startLine": 3}}}],
                    }
                ],
            }
        ],
    }
    f = parse_sarif(doc)[0]
    assert f.rule_id == "R1" and f.severity == "medium" and f.line == 3


def test_detect_format():
    assert detect_format(EXAMPLES / "sample_bandit.json") == "bandit"
    assert detect_format(EXAMPLES / "sample_semgrep.json") == "semgrep"
    assert detect_format(EXAMPLES / "sample_codeql.sarif") == "sarif"


def test_severity_normalization():
    assert normalize_severity("ERROR") == "high"
    assert normalize_severity("WARNING") == "medium"
    assert normalize_severity("9.8") == "critical"
    assert normalize_severity(5.0) == "medium"
    assert normalize_severity(None, "low") == "low"
    assert json.dumps({}) == "{}"
