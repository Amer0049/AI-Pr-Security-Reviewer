"""Command-line interface for pr-secguard."""

from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
from pathlib import Path

from . import __version__
from .builtin_scanner import scan_diff
from .diff_parser import parse_diff
from .github_client import GitHubClient, pr_number_from_event
from .models import SEVERITY_ORDER, Finding, max_severity
from .reporter import render_json, render_markdown, render_sarif, severity_counts
from .scanners import PARSERS
from .triage import PROVIDERS, triage

EXIT_OK = 0
EXIT_THRESHOLD = 1
EXIT_ERROR = 2


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pr-secguard",
        description="AI-assisted pull request security review: scope SAST findings to the diff, "
        "deduplicate, triage and produce developer-ready remediation.",
    )
    parser.add_argument("--version", action="version", version=f"pr-secguard {__version__}")
    sub = parser.add_subparsers(dest="command")

    review = sub.add_parser("review", help="Review a pull request diff")
    review.add_argument("--diff", help="Path to a unified diff (git diff base...head). Use '-' for stdin.")
    review.add_argument(
        "--base",
        help="Git ref to diff against (e.g. origin/main). Used when --diff is not given.",
    )
    review.add_argument("--semgrep", action="append", default=[], help="Semgrep JSON report (repeatable)")
    review.add_argument("--bandit", action="append", default=[], help="Bandit JSON report (repeatable)")
    review.add_argument("--sarif", action="append", default=[], help="SARIF 2.1.0 report (repeatable)")
    review.add_argument(
        "--no-builtin",
        action="store_true",
        help="Disable the built-in detector and rely only on external reports",
    )
    review.add_argument(
        "--scope",
        choices=("diff", "all"),
        default="diff",
        help="diff: only report findings on lines added in the diff (default). all: report every finding.",
    )
    review.add_argument("--provider", choices=PROVIDERS, default=None, help="Triage provider (default: auto)")
    review.add_argument("--model", default=None, help="Model name for the selected provider")
    review.add_argument("--output-markdown", help="Write the PR review comment Markdown to this file")
    review.add_argument("--output-json", help="Write the JSON report to this file")
    review.add_argument("--output-sarif", help="Write a SARIF 2.1.0 report (GitHub code scanning)")
    review.add_argument(
        "--post-pr-comment",
        action="store_true",
        help="Create or update the review comment on the pull request (needs GITHUB_TOKEN)",
    )
    review.add_argument("--dry-run", action="store_true", help="With --post-pr-comment: do not call GitHub")
    review.add_argument("--repo", default=None, help="owner/repo (default: $GITHUB_REPOSITORY)")
    review.add_argument("--pr-number", type=int, default=None, help="Pull request number (default: from event)")
    review.add_argument("--github-token", default=None, help="GitHub token (default: $GITHUB_TOKEN)")
    review.add_argument(
        "--fail-on",
        choices=("critical", "high", "medium", "low", "none"),
        default="none",
        help="Exit with code 1 if any finding is at or above this severity (default: none)",
    )
    review.add_argument(
        "--include-suppressed",
        action="store_true",
        help="Keep findings that were filtered as likely false positives",
    )
    review.add_argument("--quiet", action="store_true", help="Do not print the Markdown report to stdout")
    return parser


def _git_diff(base: str) -> str:
    for args in (["git", "diff", "--no-color", f"{base}...HEAD"], ["git", "diff", "--no-color", base]):
        proc = subprocess.run(args, capture_output=True, text=True, check=False)  # noqa: S603
        if proc.returncode == 0:
            return proc.stdout
    raise RuntimeError(f"git diff against '{base}' failed: {proc.stderr.strip()}")


def _read_diff(args: argparse.Namespace) -> str | None:
    if args.diff == "-":
        return sys.stdin.read()
    if args.diff:
        return Path(args.diff).read_text(encoding="utf-8")
    if args.base:
        return _git_diff(args.base)
    return None


def _load_reports(args: argparse.Namespace) -> list[Finding]:
    findings: list[Finding] = []
    for fmt, paths in (("semgrep", args.semgrep), ("bandit", args.bandit), ("sarif", args.sarif)):
        for p in paths:
            if not p:
                continue
            if not Path(p).is_file():
                print(f"pr-secguard: warning: {fmt} report not found: {p}", file=sys.stderr)
                continue
            findings.extend(PARSERS[fmt](p))
    return findings


def _set_output(name: str, value: str) -> None:
    out = os.environ.get("GITHUB_OUTPUT")
    if out:
        with open(out, "a", encoding="utf-8") as fh:
            fh.write(f"{name}={value}\n")


def _summary(md: str) -> None:
    path = os.environ.get("GITHUB_STEP_SUMMARY")
    if path:
        with open(path, "a", encoding="utf-8") as fh:
            fh.write(md + "\n")


def run_review(args: argparse.Namespace) -> int:
    diff_text = _read_diff(args)
    files = parse_diff(diff_text) if diff_text is not None else None
    if files is None and args.scope == "diff" and (args.semgrep or args.bandit or args.sarif):
        print("pr-secguard: no diff supplied; reporting all findings (--scope all).", file=sys.stderr)

    findings: list[Finding] = []
    if files is not None and not args.no_builtin:
        findings.extend(scan_diff(files))
    findings.extend(_load_reports(args))

    scope_files = files if (args.scope == "diff" and files is not None) else None
    result = triage(
        findings,
        files=scope_files,
        provider=args.provider,
        model=args.model,
        include_suppressed=args.include_suppressed,
    )
    # Context snippets for findings that came from reports without code.
    if files is not None:
        for t in result.findings:
            if not t.fix_before or t.fix_before == t.finding.message:
                fd = files.get(t.file)
                if fd and t.line in fd.added_lines:
                    t.fix_before = fd.added_lines[t.line].strip()

    md = render_markdown(result)
    if args.output_markdown:
        Path(args.output_markdown).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output_markdown).write_text(md, encoding="utf-8")
    if args.output_json:
        Path(args.output_json).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output_json).write_text(render_json(result), encoding="utf-8")
    if args.output_sarif:
        Path(args.output_sarif).parent.mkdir(parents=True, exist_ok=True)
        Path(args.output_sarif).write_text(render_sarif(result), encoding="utf-8")

    if not args.quiet:
        print(md)

    if args.post_pr_comment:
        repo = args.repo or os.environ.get("GITHUB_REPOSITORY")
        pr_number = args.pr_number or pr_number_from_event(os.environ.get("GITHUB_EVENT_PATH"))
        if not repo or not pr_number:
            print(
                "pr-secguard: cannot post comment: repository or pull request number unknown.",
                file=sys.stderr,
            )
        else:
            client = GitHubClient(
                args.github_token or os.environ.get("GITHUB_TOKEN"),
                api_url=os.environ.get("GITHUB_API_URL", "https://api.github.com"),
            )
            res = client.upsert_pr_comment(repo, pr_number, md, dry_run=args.dry_run)
            print(f"pr-secguard: PR comment {res.action}. {res.url or res.detail}", file=sys.stderr)

    severities = [t.severity for t in result.findings]
    highest = max_severity(severities)
    counts = severity_counts(result.findings)
    _set_output("findings_count", str(len(result.findings)))
    _set_output("highest_severity", highest)
    _set_output("report_path", args.output_markdown or "")
    _set_output("severity_counts", json.dumps(counts, separators=(",", ":")))
    _summary(md)

    print(
        f"pr-secguard: {len(result.findings)} finding(s), highest severity: {highest}, "
        f"triage: {result.provider_used}",
        file=sys.stderr,
    )
    for note in result.notes:
        print(f"pr-secguard: {note}", file=sys.stderr)

    if args.fail_on != "none" and severities:
        threshold = SEVERITY_ORDER[args.fail_on]
        if any(SEVERITY_ORDER[s] >= threshold for s in severities):
            print(f"pr-secguard: failing because findings at or above '{args.fail_on}' were found.", file=sys.stderr)
            return EXIT_THRESHOLD
    return EXIT_OK


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    if args.command != "review":
        parser.print_help()
        return EXIT_ERROR if args.command else EXIT_OK
    try:
        return run_review(args)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"pr-secguard: error: {exc}", file=sys.stderr)
        return EXIT_ERROR


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
