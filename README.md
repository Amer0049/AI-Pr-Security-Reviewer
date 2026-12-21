# 🛡️ AI PR Security Reviewer

[![CI](https://github.com/Amer0049/AI-Pr-Security-Reviewer/actions/workflows/ci.yml/badge.svg)](https://github.com/Amer0049/AI-Pr-Security-Reviewer/actions/workflows/ci.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![Dependencies](https://img.shields.io/badge/runtime%20dependencies-none-brightgreen)
![License](https://img.shields.io/badge/license-MIT-lightgrey)
![Focus](https://img.shields.io/badge/focus-defensive%20AppSec-informational)

A GitHub Action and Python CLI that turns noisy static-analysis output into a short, actionable pull request review. It keeps only the findings on lines the pull request actually changed, merges duplicates from Semgrep, Bandit, CodeQL and other SARIF tools, triages each finding with an LLM (or an offline knowledge base), and posts one idempotent review comment with the risk explained in plain English and a concrete secure fix.

> **See it now:** [`docs/sample-pr-review.md`](docs/sample-pr-review.md) is the real comment generated from [`examples/sample.diff`](examples/sample.diff) in offline demo mode.

## Demo

Watch the 1080p walkthrough showing `pr-secguard` scanning a pull request diff, triaging findings to CWE and OWASP Top 10, and generating an actionable PR review comment:

https://github.com/user-attachments/assets/6d781850-bcc9-41a1-b3c7-c339d907c9c2

## Why I built this

Static analysis tools are good at finding patterns and bad at explaining them. On a typical pull request, developers get a wall of alerts from several scanners, many of them duplicates or pre-existing issues in untouched code, and little guidance on how to fix them. As a penetration tester who has remediated a large number of findings, I kept seeing the same gap between "scanner output" and "a fix a developer can ship".

This project closes that gap in the place where fixes are cheapest, the pull request:

- **Less noise:** only findings on added or modified lines are reported, and the same issue reported by several scanners becomes one finding.
- **Consistent classification:** every finding is mapped to a CWE and the OWASP Top 10 (2021).
- **Actionable remediation:** each finding gets a plain-English explanation, the potential impact, fix guidance and a before/after code example.
- **Works anywhere:** no runtime dependencies, no API key required for the offline demo mode, and optional OpenAI-compatible, Anthropic or local Ollama models.

## Architecture

```mermaid
flowchart LR
    A[Pull request diff] --> C[Diff parser<br/>added lines + context]
    B1[Built-in checks] --> D
    B2[Semgrep JSON] --> D[Report parsers]
    B3[Bandit JSON] --> D
    B4[SARIF 2.1.0<br/>CodeQL, Trivy, ...] --> D
    C --> E[Scope to changed lines]
    D --> E
    E --> F[Deduplicate<br/>across scanners]
    F --> G[Filter likely<br/>false positives]
    G --> H{AI triage}
    H -->|OpenAI-compatible| I[Enriched findings]
    H -->|Anthropic| I
    H -->|Ollama local| I
    H -->|Demo offline| I
    I --> J[PR review comment<br/>Markdown]
    I --> K[JSON report]
    I --> L[SARIF 2.1.0<br/>code scanning]
```

## Features

| Area | What it does |
|---|---|
| Diff awareness | Parses unified diffs (modified, new and deleted files, multiple hunks) and reports only findings on added lines. |
| Built-in checks | 19 defensive pattern checks that run with zero external scanners: hardcoded secrets, `shell=True`, `os.system`, SQL string building, `eval`/`exec`, unsafe YAML/pickle loading, MD5/SHA-1, `verify=False`, debug mode, wildcard CORS, `innerHTML`, `mktemp`, and more. |
| Scanner ingestion | Normalizes Semgrep JSON, Bandit JSON and SARIF 2.1.0 (severity, CWE and location). |
| Deduplication | Merges the same issue reported by multiple scanners on the same line and lists every source. |
| False-positive filtering | Honors inline suppressions (`# nosec`, `pr-secguard: ignore`) and filters placeholder credentials in test/example code. |
| AI triage | OpenAI-compatible APIs, Anthropic, or local Ollama; deterministic offline demo mode by default and as a fallback if the LLM is unreachable. |
| Reporting | One updatable PR comment (hidden marker), JSON report, SARIF 2.1.0 for GitHub code scanning, job summary and step outputs. |
| Gating | `--fail-on critical|high|medium|low|none` controls whether the check fails. |

## Quickstart: local CLI

```bash
git clone https://github.com/Amer0049/AI-Pr-Security-Reviewer.git
cd AI-Pr-Security-Reviewer
python -m pip install -e .

# Zero-key demo run against the sample pull request
pr-secguard review \
  --diff examples/sample.diff \
  --bandit examples/sample_bandit.json \
  --semgrep examples/sample_semgrep.json \
  --sarif examples/sample_codeql.sarif \
  --provider demo \
  --output-markdown docs/sample-pr-review.md

# Review your current branch against main
git diff origin/main...HEAD > /tmp/pr.diff
pr-secguard review --diff /tmp/pr.diff --fail-on high
```

## Quickstart: GitHub Action

```yaml
name: PR Security Review
on:
  pull_request:
permissions:
  contents: read
  pull-requests: write
jobs:
  security-review:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0
      - uses: Amer0049/AI-Pr-Security-Reviewer@main
        with:
          provider: auto
          fail_on: high
```

A full example that also runs Bandit is in [`.github/workflows/example-pr-review.yml`](.github/workflows/example-pr-review.yml).

## Sample PR comment

Excerpt from [`docs/sample-pr-review.md`](docs/sample-pr-review.md):

| # | Severity | Finding | Location | CWE | OWASP | Confidence |
|---:|---|---|---|---|---|---|
| 1 | 🟧 High | Hardcoded credential or secret | `app/auth.py:10` | CWE-798 | A07:2021 | High |
| 2 | 🟧 High | SQL query built from untrusted input | `app/auth.py:15` | CWE-89 | A03:2021 | High |
| 3 | 🟧 High | Weak cryptographic algorithm | `app/auth.py:20` | CWE-327 | A02:2021 | High |
| 4 | 🟧 High | OS command injection risk | `app/auth.py:24` | CWE-78 | A03:2021 | High |
| 7 | 🟧 High | TLS certificate verification disabled | `app/config.py:17` | CWE-295 | A02:2021 | High |

Each finding is followed by its classification, the scanners that detected it, why it matters, the impact, how to fix it, and a collapsible before/after snippet:

```python
# Before
query = "SELECT id, password_hash FROM users WHERE username = '%s'" % username

# After
cursor.execute(
    "SELECT id, password_hash FROM users WHERE username = ?",
    (username,),  # bound parameter
)
```

## Triage providers

| Provider | Needs API key | Where it runs | Notes |
|---|---|---|---|
| `demo` (default fallback) | No | Offline | Deterministic knowledge base with explanations, CWE/OWASP mapping and secure fixes. |
| `openai` | Yes (`LLM_API_KEY` or `OPENAI_API_KEY`) | Any OpenAI-compatible endpoint | Set `LLM_BASE_URL` for gateways, vLLM or LM Studio. |
| `anthropic` | Yes (`LLM_API_KEY` or `ANTHROPIC_API_KEY`) | Anthropic Messages API | |
| `ollama` | No | Local Ollama (`LLM_BASE_URL`, default `http://localhost:11434`) | Code never leaves your machine. |
| `auto` | Optional | Picks `openai` if a key is set, otherwise `demo` | Default for the Action. |

Environment variables: `LLM_PROVIDER`, `LLM_API_KEY`, `LLM_MODEL`, `LLM_BASE_URL`. If an LLM call fails or returns invalid output, the reviewer falls back to demo triage and says so in the report.

## CLI reference

```
pr-secguard review
  --diff PATH|-            unified diff to review ('-' reads stdin)
  --base REF               or compute the diff against a git ref
  --semgrep PATH           Semgrep JSON report (repeatable)
  --bandit PATH            Bandit JSON report (repeatable)
  --sarif PATH             SARIF 2.1.0 report (repeatable)
  --no-builtin             disable the built-in checks
  --scope diff|all         report only changed lines (default) or every finding
  --provider P             auto | demo | openai | anthropic | ollama
  --model NAME             model name for the provider
  --output-markdown PATH   PR review comment Markdown
  --output-json PATH       JSON report
  --output-sarif PATH      SARIF 2.1.0 for code scanning
  --post-pr-comment        create or update the PR comment (GITHUB_TOKEN)
  --dry-run                show what would be posted without calling GitHub
  --fail-on LEVEL          critical | high | medium | low | none
  --include-suppressed     keep findings filtered as likely false positives
```

Exit codes: `0` success, `1` findings at or above `--fail-on`, `2` usage or input error.

### Action inputs and outputs

| Input | Default | Description |
|---|---|---|
| `provider` | `auto` | Triage provider |
| `model` | provider default | Model name |
| `llm_api_key` | empty | Optional LLM key |
| `llm_base_url` | provider default | Custom endpoint |
| `fail_on` | `none` | Severity gate |
| `post_comment` | `true` | Post/update the PR comment |
| `semgrep_report`, `bandit_report`, `sarif_report` | empty | External scanner reports |
| `use_builtin` | `true` | Run built-in checks |
| `upload_sarif` | `false` | Upload SARIF to code scanning |

| Output | Description |
|---|---|
| `findings_count` | Findings after scoping, deduplication and filtering |
| `highest_severity` | Highest reported severity, or `none` |
| `report_path` | Path to the Markdown report |

## Security and privacy design

- **Defensive only.** The tool reads diffs and scanner reports and writes explanations and fixes. It does not probe, scan or interact with running systems.
- **Least privilege.** Posting a comment needs only `pull-requests: write`; SARIF upload additionally needs `security-events: write`.
- **Secrets stay redacted.** Values that look like hardcoded secrets are masked before any snippet is sent to an LLM, and the offline demo mode sends nothing anywhere.
- **Local option.** With Ollama, triage runs entirely on your own infrastructure.
- **No runtime dependencies.** Only the Python standard library, which keeps the supply-chain surface small.
- **Human in the loop.** AI suggestions are advisory; the report says so, and a reviewer makes the final call.
- **Safe fixtures.** All sample credentials in `examples/` are clearly fake placeholders such as `EXAMPLE_DUMMY_TOKEN_DO_NOT_USE`.

## Development

```bash
python -m pip install -e ".[dev]"
pytest -v
ruff check .
```

## Limitations and roadmap

- The built-in checks are line-based patterns; pair them with Semgrep or Bandit for data-flow analysis.
- Planned: inline review comments on the exact lines, SARIF baseline comparison, and per-repository policy files.

## License

MIT © Amer

Demo video mechanical keyboard sounds from [Mechvibes](https://mechvibes.com) (CC BY 4.0).
