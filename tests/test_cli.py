import json

from conftest import EXAMPLES

from pr_secguard.cli import main


def _args(tmp_path, *extra):
    return [
        "review",
        "--diff", str(EXAMPLES / "sample.diff"),
        "--bandit", str(EXAMPLES / "sample_bandit.json"),
        "--semgrep", str(EXAMPLES / "sample_semgrep.json"),
        "--sarif", str(EXAMPLES / "sample_codeql.sarif"),
        "--provider", "demo",
        "--output-markdown", str(tmp_path / "report.md"),
        "--output-json", str(tmp_path / "report.json"),
        "--output-sarif", str(tmp_path / "report.sarif"),
        "--quiet",
        *extra,
    ]


def test_cli_end_to_end_writes_all_reports(tmp_path):
    assert main(_args(tmp_path)) == 0
    md = (tmp_path / "report.md").read_text()
    assert "AI PR Security Review" in md
    data = json.loads((tmp_path / "report.json").read_text())
    assert data["summary"]["total"] == 8
    assert json.loads((tmp_path / "report.sarif").read_text())["version"] == "2.1.0"


def test_cli_fail_on_threshold(tmp_path):
    assert main(_args(tmp_path, "--fail-on", "high")) == 1
    assert main(_args(tmp_path, "--fail-on", "critical")) == 0
    assert main(_args(tmp_path, "--fail-on", "none")) == 0


def test_cli_sets_github_outputs(tmp_path, monkeypatch):
    out = tmp_path / "gh_output"
    summary = tmp_path / "gh_summary"
    monkeypatch.setenv("GITHUB_OUTPUT", str(out))
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    assert main(_args(tmp_path)) == 0
    text = out.read_text()
    assert "findings_count=8" in text
    assert "highest_severity=high" in text
    assert "AI PR Security Review" in summary.read_text()


def test_cli_reads_diff_from_stdin(tmp_path, monkeypatch, sample_diff):
    import io
    import sys

    monkeypatch.setattr(sys, "stdin", io.StringIO(sample_diff))
    rc = main(["review", "--diff", "-", "--provider", "demo", "--output-json", str(tmp_path / "r.json"), "--quiet"])
    assert rc == 0
    assert json.loads((tmp_path / "r.json").read_text())["summary"]["total"] == 8


def test_cli_missing_report_is_a_warning(tmp_path, capsys):
    rc = main(_args(tmp_path, "--bandit", str(tmp_path / "nope.json")))
    assert rc == 0
    assert "report not found" in capsys.readouterr().err


def test_cli_scope_all_includes_findings_outside_diff(tmp_path):
    main(_args(tmp_path, "--scope", "all"))
    data = json.loads((tmp_path / "report.json").read_text())
    assert any(f["file"] == "app/legacy_jobs.py" for f in data["findings"])


def test_cli_without_command_prints_help(capsys):
    assert main([]) == 0
    assert "pr-secguard" in capsys.readouterr().out


def test_cli_post_comment_dry_run(tmp_path, capsys):
    rc = main(_args(tmp_path, "--post-pr-comment", "--dry-run", "--repo", "owner/repo", "--pr-number", "3"))
    assert rc == 0
    assert "dry-run" in capsys.readouterr().err
