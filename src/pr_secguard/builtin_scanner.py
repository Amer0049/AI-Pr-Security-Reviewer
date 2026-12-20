"""Built-in lightweight static detector.

Runs a curated set of defensive pattern checks over the *added* lines of a pull
request diff, so the reviewer works out of the box with no external scanner
installed. External Semgrep / Bandit / SARIF reports can be layered on top.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from .diff_parser import FileDiff
from .models import Finding

PY_EXT = (".py", ".pyw")
JS_EXT = (".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs")
YAML_EXT = (".yml", ".yaml")
CONFIG_EXT = YAML_EXT + (".json", ".toml", ".ini", ".cfg", ".env", ".properties", ".conf")
CODE_EXT = PY_EXT + JS_EXT + (".rb", ".php", ".java", ".go", ".cs", ".sh", ".bash")


@dataclass(frozen=True)
class Rule:
    rule_id: str
    title: str
    pattern: re.Pattern[str]
    severity: str
    category: str
    cwe: str
    extensions: tuple[str, ...] | None = None  # None = any text file
    skip_if: re.Pattern[str] | None = None


_PLACEHOLDER = re.compile(
    r"(?i)(changeme|change_me|placeholder|your[_-]?\w*here|changeme_never_match_placeholder_only|xxx+|\$\{|\{\{|<[a-z_]+>|process\.env|os\.environ|getenv)"
)

RULES: list[Rule] = [
    Rule(
        "PSG001",
        "Hardcoded credential or secret",
        re.compile(
            r"(?i)\b(\w*(?:password|passwd|pwd|secret|api[_-]?key|apikey|access[_-]?token|auth[_-]?token|token|private[_-]?key)\w*)\s*[:=]\s*[\"']([^\"']{6,})[\"']"
        ),
        "high",
        "hardcoded-secret",
        "CWE-798",
        skip_if=_PLACEHOLDER,
    ),
    Rule(
        "PSG002",
        "Cloud or service provider token committed to source",
        re.compile(
            r"\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{30,}|xox[baprs]-[A-Za-z0-9-]{10,}|sk-[A-Za-z0-9_-]{20,}|AIza[0-9A-Za-z_-]{35})\b"
        ),
        "critical",
        "hardcoded-secret",
        "CWE-798",
    ),
    Rule(
        "PSG003",
        "Private key material committed to source",
        re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"),
        "critical",
        "hardcoded-secret",
        "CWE-798",
    ),
    Rule(
        "PSG010",
        "subprocess call with shell=True",
        re.compile(r"\bsubprocess\.(?:run|call|check_call|check_output|Popen)\s*\(.*\bshell\s*=\s*True"),
        "high",
        "command-injection",
        "CWE-78",
        PY_EXT,
    ),
    Rule(
        "PSG011",
        "Use of os.system or os.popen",
        re.compile(r"\bos\.(?:system|popen)\s*\("),
        "high",
        "command-injection",
        "CWE-78",
        PY_EXT,
    ),
    Rule(
        "PSG012",
        "child_process exec with dynamic command string",
        re.compile(r"\bexec(?:Sync)?\s*\(\s*(?:`[^`]*\$\{|['\"][^'\"`]*['\"]\s*\+|\w+\s*\+)"),
        "high",
        "command-injection",
        "CWE-78",
        JS_EXT,
    ),
    Rule(
        "PSG020",
        "SQL query built with string formatting or concatenation",
        re.compile(
            r"(?i)(?:\b(?:execute|executemany|executescript|raw|query)\s*\(\s*f[\"']"
            r"|[\"']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*[\"']\s*(?:%|\+|\.format\s*\()"
            r"|f[\"']\s*(?:SELECT|INSERT|UPDATE|DELETE)\b[^\"']*\{)"
        ),
        "high",
        "sql-injection",
        "CWE-89",
        CODE_EXT,
    ),
    Rule(
        "PSG030",
        "Use of eval() or exec() on potentially untrusted input",
        re.compile(r"(?<![.\w])(?:eval|exec)\s*\("),
        "high",
        "code-injection",
        "CWE-95",
        PY_EXT + JS_EXT,
        skip_if=re.compile(r"\b(?:cursor|db|conn|connection|stmt|statement)\.exec\w*\s*\("),
    ),
    Rule(
        "PSG031",
        "Dynamic code execution via Function constructor or setTimeout string",
        re.compile(r"\bnew\s+Function\s*\(|\bset(?:Timeout|Interval)\s*\(\s*[\"']"),
        "medium",
        "code-injection",
        "CWE-95",
        JS_EXT,
    ),
    Rule(
        "PSG040",
        "Unsafe YAML deserialization (yaml.load without SafeLoader)",
        re.compile(r"\byaml\.(?:load|unsafe_load|full_load)\s*\("),
        "high",
        "unsafe-deserialization",
        "CWE-502",
        PY_EXT,
        skip_if=re.compile(r"Loader\s*=\s*(?:yaml\.)?(?:Safe|CSafe)Loader|safe_load"),
    ),
    Rule(
        "PSG041",
        "Unsafe pickle deserialization",
        re.compile(r"\b(?:pickle|cPickle|dill)\.loads?\s*\("),
        "high",
        "unsafe-deserialization",
        "CWE-502",
        PY_EXT,
    ),
    Rule(
        "PSG050",
        "Weak hash algorithm (MD5 or SHA-1)",
        re.compile(r"\bhashlib\.(?:md5|sha1)\s*\(|\bMD5\.new\s*\(|createHash\s*\(\s*[\"'](?:md5|sha1)[\"']"),
        "medium",
        "weak-crypto",
        "CWE-327",
        CODE_EXT,
    ),
    Rule(
        "PSG051",
        "Weak cipher or insecure randomness for security purposes",
        re.compile(r"\b(?:DES|ARC4|Blowfish)\.new\s*\(|\bCrypto\.Cipher\.DES\b|\brandom\.(?:random|randint|choice)\s*\(.*(?:token|secret|password|otp|key)"),
        "medium",
        "weak-crypto",
        "CWE-327",
        PY_EXT,
    ),
    Rule(
        "PSG060",
        "TLS certificate verification disabled (verify=False)",
        re.compile(r"\bverify\s*=\s*False\b|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED\s*[=:]\s*[\"']?0"),
        "high",
        "tls-verification-disabled",
        "CWE-295",
        CODE_EXT + CONFIG_EXT,
    ),
    Rule(
        "PSG070",
        "Flask/Django debug mode enabled",
        re.compile(r"\bapp\.run\s*\(.*\bdebug\s*=\s*True|^\s*DEBUG\s*=\s*True\b"),
        "medium",
        "debug-enabled",
        "CWE-489",
        PY_EXT,
    ),
    Rule(
        "PSG071",
        "Overly permissive CORS configuration",
        re.compile(r"Access-Control-Allow-Origin[\"']?\s*[:,]\s*[\"']\*|\borigins?\s*=\s*\[?\s*[\"']\*[\"']"),
        "medium",
        "permissive-cors",
        "CWE-942",
    ),
    Rule(
        "PSG080",
        "Use of innerHTML / dangerouslySetInnerHTML (possible DOM XSS)",
        re.compile(r"\.innerHTML\s*=|dangerouslySetInnerHTML|\bdocument\.write\s*\("),
        "medium",
        "xss",
        "CWE-79",
        JS_EXT + (".html", ".vue"),
    ),
    Rule(
        "PSG090",
        "Insecure temporary file creation (mktemp)",
        re.compile(r"\btempfile\.mktemp\s*\("),
        "medium",
        "insecure-temp-file",
        "CWE-377",
        PY_EXT,
    ),
    Rule(
        "PSG100",
        "Binding to all network interfaces (0.0.0.0)",
        re.compile(r"\bhost\s*=\s*[\"']0\.0\.0\.0[\"']"),
        "low",
        "network-exposure",
        "CWE-668",
        PY_EXT,
    ),
]

_COMMENT = re.compile(r"^\s*(#|//|/\*|\*|--)")


def _ext_ok(path: str, rule: Rule) -> bool:
    if rule.extensions is None:
        return True
    lower = path.lower()
    if lower.endswith(".env") or "/.env" in lower or lower.split("/")[-1].startswith(".env"):
        return ".env" in rule.extensions
    return lower.endswith(rule.extensions)


def scan_file_diff(fd: FileDiff) -> list[Finding]:
    findings: list[Finding] = []
    for line_no in sorted(fd.added_lines):
        text = fd.added_lines[line_no]
        if not text.strip() or _COMMENT.match(text):
            continue
        for rule in RULES:
            if not _ext_ok(fd.path, rule):
                continue
            if not rule.pattern.search(text):
                continue
            if rule.skip_if is not None and rule.skip_if.search(text):
                continue
            findings.append(
                Finding(
                    rule_id=rule.rule_id,
                    message=rule.title,
                    file=fd.path,
                    line=line_no,
                    severity=rule.severity,
                    scanner="builtin",
                    cwe=rule.cwe,
                    snippet=text.strip(),
                    category=rule.category,
                )
            )
    return findings


def scan_diff(files: dict[str, FileDiff]) -> list[Finding]:
    """Run the built-in detector over every changed file in a parsed diff."""
    out: list[Finding] = []
    for fd in files.values():
        out.extend(scan_file_diff(fd))
    return out
