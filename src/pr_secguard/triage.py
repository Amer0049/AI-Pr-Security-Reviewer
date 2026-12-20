"""Triage engine: scope, deduplicate, classify, filter and explain findings.

The engine has two layers:

1. A deterministic knowledge base (CWE -> OWASP mapping, plain-English risk
   explanation, remediation guidance and secure code examples). This powers the
   offline ``--provider demo`` mode and is also the fallback whenever an LLM
   call fails or returns unusable output.
2. Optional LLM enrichment through OpenAI-compatible, Anthropic or local Ollama
   endpoints, using only the Python standard library (``urllib``).
"""

from __future__ import annotations

import json
import os
import re
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any

from .diff_parser import FileDiff, normalize_path
from .models import SEVERITY_ORDER, Finding, TriagedFinding

# --------------------------------------------------------------------------- #
# Knowledge base
# --------------------------------------------------------------------------- #


@dataclass(frozen=True)
class Category:
    key: str
    title: str
    cwe: str
    cwe_name: str
    owasp: str
    explanation: str
    impact: str
    remediation: str
    fix_after: str
    confidence: str = "medium"


CATEGORIES: dict[str, Category] = {
    c.key: c
    for c in [
        Category(
            "hardcoded-secret",
            "Hardcoded credential or secret",
            "CWE-798",
            "Use of Hard-coded Credentials",
            "A07:2021 - Identification and Authentication Failures",
            "A password, API key or token is written directly in source code. Anyone with read "
            "access to the repository, its history, forks or build logs can recover it, and "
            "rotating it later requires a code change and redeploy.",
            "Leaked credentials commonly lead to unauthorized access to databases, cloud "
            "accounts or third-party APIs, and they persist in git history even after removal.",
            "Load the value from an environment variable or a secrets manager at runtime, keep "
            "it out of version control, and rotate any credential that was ever committed.",
            'import os\n\nAPI_TOKEN = os.environ["API_TOKEN"]  # injected by the runtime / secrets manager',
            "high",
        ),
        Category(
            "command-injection",
            "OS command injection risk",
            "CWE-78",
            "Improper Neutralization of Special Elements used in an OS Command",
            "A03:2021 - Injection",
            "A shell command is built from, or executed through a shell with, values that may be "
            "influenced by a user. Shell metacharacters such as ; | && or $( ) can change which "
            "program actually runs.",
            "An attacker who controls part of the command can run arbitrary operating-system "
            "commands with the privileges of the application.",
            "Avoid the shell: pass the command as a list of arguments with shell=False, validate "
            "inputs against an allow-list, and never concatenate untrusted data into a command string.",
            'import subprocess\n\n# Arguments are passed as a list; no shell interprets metacharacters.\nsubprocess.run(["generate-report", report_name], shell=False, check=True)',
            "high",
        ),
        Category(
            "sql-injection",
            "SQL query built from untrusted input",
            "CWE-89",
            "Improper Neutralization of Special Elements used in an SQL Command",
            "A03:2021 - Injection",
            "The SQL statement is assembled with string formatting, f-strings or concatenation, "
            "so user-controlled values become part of the query syntax instead of being treated "
            "strictly as data.",
            "Attackers can alter the query logic to bypass authentication, read or modify other "
            "users' records, or in some databases execute further commands.",
            "Use parameterized queries (bound parameters) or an ORM, and validate input types. "
            "Never build SQL by interpolating values into the query string.",
            'cursor.execute(\n    "SELECT id, email FROM users WHERE username = ?",\n    (username,),  # bound parameter\n)',
            "high",
        ),
        Category(
            "code-injection",
            "Dynamic code execution (eval/exec)",
            "CWE-95",
            "Improper Neutralization of Directives in Dynamically Evaluated Code",
            "A03:2021 - Injection",
            "eval(), exec() or an equivalent dynamic-code API evaluates a string as code. If any "
            "part of that string can be influenced externally, it becomes remote code execution.",
            "Full compromise of the process: arbitrary code can read secrets, modify data or "
            "pivot to other systems.",
            "Replace dynamic evaluation with explicit parsing (for example ast.literal_eval for "
            "literals, json.loads for JSON) or a dispatch table of allowed functions.",
            "import ast\n\n# Safely parse literals instead of evaluating code.\nvalue = ast.literal_eval(user_expression)",
            "medium",
        ),
        Category(
            "unsafe-deserialization",
            "Unsafe deserialization",
            "CWE-502",
            "Deserialization of Untrusted Data",
            "A08:2021 - Software and Data Integrity Failures",
            "The code deserializes data with a loader that can construct arbitrary Python objects "
            "(for example yaml.load without SafeLoader, or pickle). Crafted input can trigger "
            "object construction with attacker-chosen behaviour.",
            "Deserializing untrusted data can lead to arbitrary code execution or denial of service.",
            "Use yaml.safe_load (or Loader=yaml.SafeLoader), prefer data-only formats such as JSON, "
            "and never unpickle data from untrusted sources.",
            "import yaml\n\nconfig = yaml.safe_load(raw_config)  # constructs only basic types",
            "high",
        ),
        Category(
            "weak-crypto",
            "Weak cryptographic algorithm",
            "CWE-327",
            "Use of a Broken or Risky Cryptographic Algorithm",
            "A02:2021 - Cryptographic Failures",
            "The code uses a deprecated algorithm such as MD5 or SHA-1. These are fast to compute "
            "and have known collision or brute-force weaknesses.",
            "Password hashes can be cracked quickly after a database leak, and integrity checks "
            "can potentially be forged.",
            "For passwords use a memory-hard password hashing function (Argon2id, bcrypt or "
            "scrypt) with a unique salt. For integrity use SHA-256 or stronger.",
            "from argon2 import PasswordHasher\n\nph = PasswordHasher()\ndigest = ph.hash(password)  # salted, memory-hard",
            "high",
        ),
        Category(
            "tls-verification-disabled",
            "TLS certificate verification disabled",
            "CWE-295",
            "Improper Certificate Validation",
            "A02:2021 - Cryptographic Failures",
            "Certificate verification is turned off (verify=False or equivalent), so the client "
            "accepts any certificate, including one presented by an interceptor.",
            "Traffic can be read or modified by a man-in-the-middle attacker, exposing credentials "
            "and data in transit.",
            "Keep verification enabled (the default). For internal CAs, pass the CA bundle path "
            "instead of disabling verification.",
            'response = requests.get(url, timeout=10, verify="/etc/ssl/certs/internal-ca.pem")',
            "high",
        ),
        Category(
            "debug-enabled",
            "Debug mode enabled",
            "CWE-489",
            "Active Debug Code",
            "A05:2021 - Security Misconfiguration",
            "Debug mode exposes interactive tracebacks, configuration details and sometimes an "
            "in-browser console.",
            "Information disclosure, and in some frameworks remote code execution through the debugger.",
            "Drive debug mode from configuration and default it to off outside local development.",
            'import os\n\napp.run(debug=os.environ.get("FLASK_DEBUG", "0") == "1")',
            "medium",
        ),
        Category(
            "permissive-cors",
            "Overly permissive CORS policy",
            "CWE-942",
            "Permissive Cross-domain Policy with Untrusted Domains",
            "A05:2021 - Security Misconfiguration",
            "The application allows cross-origin requests from any origin (wildcard *).",
            "Combined with credentialed requests or sensitive endpoints, other websites may be "
            "able to read responses on behalf of a user.",
            "Allow-list the specific trusted origins and avoid combining wildcards with credentials.",
            'CORS(app, origins=["https://app.example.com"])  # explicit allow-list',
            "medium",
        ),
        Category(
            "xss",
            "Unsafe DOM HTML assignment (XSS)",
            "CWE-79",
            "Improper Neutralization of Input During Web Page Generation",
            "A03:2021 - Injection",
            "HTML is written into the page through innerHTML, document.write or "
            "dangerouslySetInnerHTML, which does not escape markup.",
            "If the value contains user input, script can run in the victim's browser and steal "
            "sessions or perform actions as the user.",
            "Use textContent for text, or sanitize HTML with a vetted library before rendering.",
            "element.textContent = userSuppliedText;  // rendered as text, never parsed as HTML",
            "medium",
        ),
        Category(
            "insecure-temp-file",
            "Insecure temporary file creation",
            "CWE-377",
            "Insecure Temporary File",
            "A01:2021 - Broken Access Control",
            "tempfile.mktemp returns a name without creating the file, leaving a race window "
            "between name generation and file creation.",
            "A local attacker can pre-create or symlink the path and overwrite or read files.",
            "Use tempfile.NamedTemporaryFile or tempfile.mkstemp, which create the file atomically.",
            "import tempfile\n\nwith tempfile.NamedTemporaryFile(delete=False) as tmp:\n    tmp.write(data)",
            "medium",
        ),
        Category(
            "network-exposure",
            "Service bound to all interfaces",
            "CWE-668",
            "Exposure of Resource to Wrong Sphere",
            "A05:2021 - Security Misconfiguration",
            "Binding to 0.0.0.0 makes the service reachable on every network interface.",
            "Development servers or internal services may become reachable from untrusted networks.",
            "Bind to 127.0.0.1 for local-only services, or enforce exposure through network policy.",
            'app.run(host="127.0.0.1")',
            "low",
        ),
        Category(
            "path-traversal",
            "Path traversal",
            "CWE-22",
            "Improper Limitation of a Pathname to a Restricted Directory",
            "A01:2021 - Broken Access Control",
            "A file path is built from external input without confining it to an intended directory.",
            "Attackers may read or overwrite files outside the intended directory.",
            "Resolve the path and verify it stays inside the allowed base directory, or map user "
            "input to an allow-list of files.",
            'base = Path("/srv/files").resolve()\ntarget = (base / user_name).resolve()\nif not target.is_relative_to(base):\n    raise ValueError("invalid path")',
            "medium",
        ),
        Category(
            "ssrf",
            "Server-side request forgery",
            "CWE-918",
            "Server-Side Request Forgery",
            "A10:2021 - Server-Side Request Forgery",
            "The server makes an outbound request to a URL that can be influenced by a user.",
            "Attackers can reach internal services or cloud metadata endpoints from the server.",
            "Allow-list destination hosts and schemes, and block private and link-local address ranges.",
            'ALLOWED_HOSTS = {"api.example.com"}\nif urlparse(url).hostname not in ALLOWED_HOSTS:\n    raise ValueError("host not allowed")',
            "medium",
        ),
        Category(
            "generic",
            "Security finding",
            "CWE-693",
            "Protection Mechanism Failure",
            "Unmapped - review manually",
            "A static analysis tool flagged this line as a potential security weakness.",
            "Impact depends on context; review the scanner message and surrounding code.",
            "Review the flagged code against secure coding guidance and add a regression test.",
            "# See the scanner message and apply the recommended secure pattern.",
            "low",
        ),
    ]
}

CWE_TO_CATEGORY = {c.cwe: c.key for c in CATEGORIES.values() if c.key != "generic"}
CWE_TO_CATEGORY.update({"CWE-259": "hardcoded-secret", "CWE-321": "hardcoded-secret", "CWE-326": "weak-crypto", "CWE-328": "weak-crypto", "CWE-94": "code-injection"})

# Rule-id hints for scanners that do not attach a CWE.
RULE_HINTS: list[tuple[re.Pattern[str], str]] = [
    (re.compile(r"(?i)B105|B106|B107|hardcoded.?password|secret"), "hardcoded-secret"),
    (re.compile(r"(?i)B602|B604|B605|B607|subprocess|shell"), "command-injection"),
    (re.compile(r"(?i)B608|sql"), "sql-injection"),
    (re.compile(r"(?i)B307|eval"), "code-injection"),
    (re.compile(r"(?i)B506|B301|yaml|pickle|deserial"), "unsafe-deserialization"),
    (re.compile(r"(?i)B324|B303|B304|md5|sha1|weak.?hash"), "weak-crypto"),
    (re.compile(r"(?i)verify|certificate|tls"), "tls-verification-disabled"),
    (re.compile(r"(?i)B201|debug"), "debug-enabled"),
    (re.compile(r"(?i)traversal"), "path-traversal"),
    (re.compile(r"(?i)ssrf"), "ssrf"),
    (re.compile(r"(?i)xss|innerhtml"), "xss"),
]

_SUPPRESS = re.compile(r"(?i)#\s*(nosec|noqa:\s*security|pr-secguard:\s*ignore)|//\s*pr-secguard:\s*ignore")
_TEST_PATH = re.compile(r"(^|/)(tests?|testing|fixtures?|examples?|docs?)/|(^|/)test_[^/]*$|_test\.py$|\.spec\.[jt]sx?$")
_SECRET_WORDS = re.compile(r"(?i)(password|passwd|pwd|secret|token|api[_-]?key)")


def specific_fix(cat: Category, snippet: str) -> str:
    """Pick a fix example that matches the concrete API used on the flagged line."""
    text = snippet or ""
    if cat.key == "unsafe-deserialization" and re.search(r"\bpickle\b|\bdill\b", text):
        return (
            "import json\n\n"
            "# Use a data-only format; never unpickle data that could be tampered with.\n"
            'session = json.loads(blob.decode("utf-8"))'
        )
    if cat.key == "xss" and "dangerouslySetInnerHTML" in text:
        return (
            "// Render as text, or sanitize with a vetted library such as DOMPurify.\n"
            "<div>{userSuppliedText}</div>"
        )
    return cat.fix_after



def categorize(f: Finding) -> str:
    if f.category and f.category in CATEGORIES:
        return f.category
    if f.cwe and f.cwe.upper() in CWE_TO_CATEGORY:
        return CWE_TO_CATEGORY[f.cwe.upper()]
    haystack = f"{f.rule_id} {f.message}"
    for pattern, key in RULE_HINTS:
        if pattern.search(haystack):
            return key
    return "generic"


# --------------------------------------------------------------------------- #
# Scope, dedupe, false-positive filtering
# --------------------------------------------------------------------------- #


def _match_file(path: str, files: dict[str, FileDiff]) -> FileDiff | None:
    p = normalize_path(path)
    if p in files:
        return files[p]
    for key, fd in files.items():
        if p.endswith("/" + key) or key.endswith("/" + p):
            return fd
    return None


def scope_to_diff(findings: list[Finding], files: dict[str, FileDiff] | None) -> list[Finding]:
    """Keep only findings on lines added by the pull request."""
    if files is None:
        return findings
    scoped: list[Finding] = []
    for f in findings:
        fd = _match_file(f.file, files)
        if fd is None:
            continue
        if f.line in fd.added_lines:
            f.file = fd.path
            if not f.snippet:
                f.snippet = fd.added_lines[f.line].strip()
            scoped.append(f)
    return scoped


@dataclass
class _Group:
    primary: Finding
    members: list[Finding]


def deduplicate(findings: list[Finding]) -> list[_Group]:
    """Merge findings from different scanners that describe the same issue."""
    groups: dict[tuple[str, int, str], _Group] = {}
    for f in findings:
        key = (normalize_path(f.file), f.line, categorize(f))
        if key in groups:
            g = groups[key]
            g.members.append(f)
            if SEVERITY_ORDER[f.severity] > SEVERITY_ORDER[g.primary.severity]:
                g.primary = f
        else:
            groups[key] = _Group(primary=f, members=[f])
    return list(groups.values())


def false_positive_reason(f: Finding) -> str | None:
    snippet = f.snippet or ""
    if _SUPPRESS.search(snippet):
        return "suppressed inline by the developer"
    if categorize(f) == "hardcoded-secret" and _TEST_PATH.search(normalize_path(f.file)):
        return "placeholder credential in test/example code"
    if categorize(f) == "hardcoded-secret" and _SECRET_WORDS.search(snippet):
        m = re.search(r"[:=]\s*[\"']([^\"']*)[\"']", snippet)
        if m and m.group(1).strip() == "":
            return "empty value"
    return None


# --------------------------------------------------------------------------- #
# LLM providers
# --------------------------------------------------------------------------- #

PROVIDERS = ("auto", "demo", "openai", "anthropic", "ollama")


@dataclass
class LLMConfig:
    provider: str = "demo"
    model: str | None = None
    api_key: str | None = None
    base_url: str | None = None
    timeout: float = 60.0

    @classmethod
    def from_env(cls, provider: str | None = None, model: str | None = None) -> LLMConfig:
        chosen = (provider or os.environ.get("LLM_PROVIDER") or "auto").lower()
        key = os.environ.get("LLM_API_KEY")
        if chosen == "auto":
            if key and os.environ.get("LLM_PROVIDER") in (None, "", "auto"):
                chosen = "openai"
            elif key:
                chosen = os.environ.get("LLM_PROVIDER", "openai").lower()
            else:
                chosen = "demo"
        if chosen not in PROVIDERS:
            raise ValueError(f"Unknown provider '{chosen}'. Choose from: {', '.join(PROVIDERS)}")
        if not key:
            key = {
                "openai": os.environ.get("OPENAI_API_KEY"),
                "anthropic": os.environ.get("ANTHROPIC_API_KEY"),
            }.get(chosen)
        defaults = {"openai": "gpt-4o-mini", "anthropic": "claude-3-5-haiku-latest", "ollama": "llama3.1"}
        return cls(
            provider=chosen,
            model=model or os.environ.get("LLM_MODEL") or defaults.get(chosen),
            api_key=key,
            base_url=os.environ.get("LLM_BASE_URL"),
        )


SYSTEM_PROMPT = (
    "You are a senior application security engineer reviewing static-analysis findings on the "
    "lines added in a pull request. Your job is defensive triage and remediation guidance. "
    "For each finding decide whether it is a likely false positive, assign a severity "
    "(critical, high, medium, low, info) and confidence (high, medium, low), explain the risk in "
    "plain English for a developer, and give a concrete secure fix. "
    "Reply with JSON only: an object with a key \"findings\" whose value is a list of objects with "
    "keys id, likely_false_positive (boolean), severity, confidence, explanation, impact, "
    "remediation, fix_after (secure code only)."
)


def _post_json(url: str, payload: dict[str, Any], headers: dict[str, str], timeout: float) -> dict[str, Any]:
    req = urllib.request.Request(
        url,
        data=json.dumps(payload).encode("utf-8"),
        headers={"Content-Type": "application/json", **headers},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=timeout) as resp:  # noqa: S310 - configured endpoint
        return json.loads(resp.read().decode("utf-8"))


def call_llm(cfg: LLMConfig, user_prompt: str) -> str:
    if cfg.provider == "anthropic":
        if not cfg.api_key:
            raise RuntimeError("Anthropic provider requires LLM_API_KEY or ANTHROPIC_API_KEY")
        base = (cfg.base_url or "https://api.anthropic.com").rstrip("/")
        data = _post_json(
            f"{base}/v1/messages",
            {
                "model": cfg.model,
                "max_tokens": 4096,
                "system": SYSTEM_PROMPT,
                "messages": [{"role": "user", "content": user_prompt}],
            },
            {"x-api-key": cfg.api_key, "anthropic-version": "2023-06-01"},
            cfg.timeout,
        )
        return "".join(block.get("text", "") for block in data.get("content", []))

    if cfg.provider == "ollama":
        base = (cfg.base_url or "http://localhost:11434").rstrip("/")
        data = _post_json(
            f"{base}/api/chat",
            {
                "model": cfg.model,
                "stream": False,
                "format": "json",
                "messages": [
                    {"role": "system", "content": SYSTEM_PROMPT},
                    {"role": "user", "content": user_prompt},
                ],
            },
            {},
            cfg.timeout,
        )
        return str((data.get("message") or {}).get("content", ""))

    # OpenAI-compatible (OpenAI, Azure-style gateways, vLLM, LM Studio, ...)
    if not cfg.api_key:
        raise RuntimeError("OpenAI-compatible provider requires LLM_API_KEY or OPENAI_API_KEY")
    base = (cfg.base_url or "https://api.openai.com/v1").rstrip("/")
    data = _post_json(
        f"{base}/chat/completions",
        {
            "model": cfg.model,
            "temperature": 0,
            "response_format": {"type": "json_object"},
            "messages": [
                {"role": "system", "content": SYSTEM_PROMPT},
                {"role": "user", "content": user_prompt},
            ],
        },
        {"Authorization": f"Bearer {cfg.api_key}"},
        cfg.timeout,
    )
    return str(data["choices"][0]["message"]["content"])


def _extract_json(text: str) -> Any:
    text = text.strip()
    fence = re.search(r"```(?:json)?\s*(.*?)\s*```", text, re.DOTALL)
    if fence:
        text = fence.group(1)
    try:
        return json.loads(text)
    except json.JSONDecodeError:
        start, end = text.find("{"), text.rfind("}")
        if start != -1 and end > start:
            return json.loads(text[start : end + 1])
        raise


def _redact(snippet: str, category: str) -> str:
    if category != "hardcoded-secret":
        return snippet
    return re.sub(r"([\"'])([^\"']{4})[^\"']*([\"'])", r"\1\2********\3", snippet)


# --------------------------------------------------------------------------- #
# Orchestration
# --------------------------------------------------------------------------- #


@dataclass
class TriageResult:
    findings: list[TriagedFinding]
    suppressed: list[tuple[Finding, str]]
    provider_used: str
    notes: list[str]


def _baseline(group: _Group, files: dict[str, FileDiff] | None) -> TriagedFinding:
    f = group.primary
    cat = CATEGORIES[categorize(f)]
    snippet = f.snippet
    if not snippet and files is not None:
        fd = _match_file(f.file, files)
        if fd is not None:
            snippet = fd.added_lines.get(f.line, fd.new_lines.get(f.line, "")).strip()
    severity = f.severity
    if cat.key == "hardcoded-secret" and f.rule_id in ("PSG002", "PSG003"):
        severity = "critical"
    sources = sorted({m.scanner for m in group.members})
    rule_ids = sorted({m.rule_id for m in group.members})
    cwe = f.cwe or cat.cwe
    return TriagedFinding(
        finding=f,
        severity=severity,
        confidence=cat.confidence if len(sources) == 1 else "high",
        category=cat.key,
        cwe=cwe,
        cwe_name=cat.cwe_name if cwe == cat.cwe else CATEGORIES.get(CWE_TO_CATEGORY.get(cwe, ""), cat).cwe_name,
        owasp=cat.owasp,
        title=cat.title if cat.key != "generic" else (f.message[:80] or cat.title),
        explanation=cat.explanation,
        impact=cat.impact,
        remediation=cat.remediation,
        fix_before=snippet or f.message,
        fix_after=specific_fix(cat, snippet or f.message),
        sources=sources,
        rule_ids=rule_ids,
        triaged_by="demo",
    )


def _apply_llm(items: list[TriagedFinding], cfg: LLMConfig, notes: list[str]) -> str:
    payload = [
        {
            "id": i,
            "rule_ids": t.rule_ids,
            "file": t.file,
            "line": t.line,
            "scanner_severity": t.severity,
            "cwe": t.cwe,
            "scanner_message": t.finding.message,
            "code": _redact(t.fix_before, t.category),
        }
        for i, t in enumerate(items)
    ]
    try:
        raw = call_llm(cfg, "Triage these findings:\n" + json.dumps(payload, indent=2))
        parsed = _extract_json(raw)
        results = parsed.get("findings", parsed) if isinstance(parsed, dict) else parsed
        by_id = {int(r["id"]): r for r in results if isinstance(r, dict) and "id" in r}
    except (urllib.error.URLError, RuntimeError, ValueError, KeyError, TypeError, OSError) as exc:
        notes.append(f"LLM provider '{cfg.provider}' unavailable ({type(exc).__name__}); used offline demo triage.")
        return "demo"

    for i, t in enumerate(items):
        r = by_id.get(i)
        if not r:
            continue
        sev = str(r.get("severity", "")).lower()
        if sev in SEVERITY_ORDER:
            t.severity = sev
        conf = str(r.get("confidence", "")).lower()
        if conf in ("high", "medium", "low"):
            t.confidence = conf
        for attr in ("explanation", "impact", "remediation", "fix_after"):
            val = r.get(attr)
            if isinstance(val, str) and val.strip():
                setattr(t, attr, val.strip())
        t.likely_false_positive = bool(r.get("likely_false_positive", False))
        t.triaged_by = cfg.provider
    return cfg.provider


def triage(
    findings: list[Finding],
    files: dict[str, FileDiff] | None = None,
    provider: str | None = None,
    model: str | None = None,
    include_suppressed: bool = False,
    llm_config: LLMConfig | None = None,
) -> TriageResult:
    notes: list[str] = []
    cfg = llm_config or LLMConfig.from_env(provider, model)

    scoped = scope_to_diff(findings, files)
    groups = deduplicate(scoped)

    kept: list[TriagedFinding] = []
    suppressed: list[tuple[Finding, str]] = []
    for g in groups:
        reason = false_positive_reason(g.primary)
        t = _baseline(g, files)
        if reason:
            t.likely_false_positive = True
            suppressed.append((g.primary, reason))
            if not include_suppressed:
                continue
        kept.append(t)

    kept.sort(key=lambda t: (-SEVERITY_ORDER[t.severity], t.file, t.line))

    provider_used = "demo"
    if cfg.provider != "demo" and kept:
        provider_used = _apply_llm(kept, cfg, notes)
        kept = [t for t in kept if include_suppressed or not t.likely_false_positive or t.triaged_by == "demo"]
        kept.sort(key=lambda t: (-SEVERITY_ORDER[t.severity], t.file, t.line))
    elif cfg.provider != "demo":
        provider_used = cfg.provider

    return TriageResult(findings=kept, suppressed=suppressed, provider_used=provider_used, notes=notes)
