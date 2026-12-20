<!-- pr-secguard-report -->
## 🛡️ AI PR Security Review

Found **8** security finding(s) in the changed lines. Each item below explains the risk and includes a suggested secure fix.

| Severity | Count |
|---|---:|
| 🟧 High | 7 |
| 🟨 Medium | 1 |

| # | Severity | Finding | Location | CWE | OWASP | Confidence |
|---:|---|---|---|---|---|---|
| 1 | 🟧 High | [Hardcoded credential or secret](#finding-1) | `app/auth.py:10` | CWE-798 | A07:2021 | High |
| 2 | 🟧 High | [SQL query built from untrusted input](#finding-2) | `app/auth.py:15` | CWE-89 | A03:2021 | High |
| 3 | 🟧 High | [Weak cryptographic algorithm](#finding-3) | `app/auth.py:20` | CWE-327 | A02:2021 | High |
| 4 | 🟧 High | [OS command injection risk](#finding-4) | `app/auth.py:24` | CWE-78 | A03:2021 | High |
| 5 | 🟧 High | [Unsafe deserialization](#finding-5) | `app/config.py:9` | CWE-502 | A08:2021 | High |
| 6 | 🟧 High | [Unsafe deserialization](#finding-6) | `app/config.py:13` | CWE-502 | A08:2021 | High |
| 7 | 🟧 High | [TLS certificate verification disabled](#finding-7) | `app/config.py:17` | CWE-295 | A02:2021 | High |
| 8 | 🟨 Medium | [Unsafe DOM HTML assignment (XSS)](#finding-8) | `static/search.js:8` | CWE-79 | A03:2021 | High |

<a id="finding-1"></a>
### 1. 🟧 Hardcoded credential or secret

**Location:** `app/auth.py:10` · **Severity:** High · **Confidence:** High  
**Classification:** [CWE-798: Use of Hard-coded Credentials](https://cwe.mitre.org/data/definitions/798.html) · OWASP A07:2021 - Identification and Authentication Failures  
**Detected by:** builtin (`PSG001`)

**Why it matters:** A password, API key or token is written directly in source code. Anyone with read access to the repository, its history, forks or build logs can recover it, and rotating it later requires a code change and redeploy.

**Potential impact:** Leaked credentials commonly lead to unauthorized access to databases, cloud accounts or third-party APIs, and they persist in git history even after removal.

**How to fix:** Load the value from an environment variable or a secrets manager at runtime, keep it out of version control, and rotate any credential that was ever committed.

<details>
<summary>Suggested fix (before / after)</summary>

**Before**

```python
API_TOKEN = "EXAMPLE_DUMMY_TOKEN_DO_NOT_USE"
```

**After**

```python
import os

API_TOKEN = os.environ["API_TOKEN"]  # injected by the runtime / secrets manager
```

</details>

<a id="finding-2"></a>
### 2. 🟧 SQL query built from untrusted input

**Location:** `app/auth.py:15` · **Severity:** High · **Confidence:** High  
**Classification:** [CWE-89: Improper Neutralization of Special Elements used in an SQL Command](https://cwe.mitre.org/data/definitions/89.html) · OWASP A03:2021 - Injection  
**Detected by:** bandit, builtin, semgrep (`B608`, `PSG020`, `python.lang.security.audit.formatted-sql-query.formatted-sql-query`)

**Why it matters:** The SQL statement is assembled with string formatting, f-strings or concatenation, so user-controlled values become part of the query syntax instead of being treated strictly as data.

**Potential impact:** Attackers can alter the query logic to bypass authentication, read or modify other users' records, or in some databases execute further commands.

**How to fix:** Use parameterized queries (bound parameters) or an ORM, and validate input types. Never build SQL by interpolating values into the query string.

<details>
<summary>Suggested fix (before / after)</summary>

**Before**

```python
query = "SELECT id, password_hash FROM users WHERE username = '%s'" % username
```

**After**

```python
cursor.execute(
    "SELECT id, email FROM users WHERE username = ?",
    (username,),  # bound parameter
)
```

</details>

<a id="finding-3"></a>
### 3. 🟧 Weak cryptographic algorithm

**Location:** `app/auth.py:20` · **Severity:** High · **Confidence:** High  
**Classification:** [CWE-327: Use of a Broken or Risky Cryptographic Algorithm](https://cwe.mitre.org/data/definitions/327.html) · OWASP A02:2021 - Cryptographic Failures  
**Detected by:** bandit, builtin (`B324`, `PSG050`)

**Why it matters:** The code uses a deprecated algorithm such as MD5 or SHA-1. These are fast to compute and have known collision or brute-force weaknesses.

**Potential impact:** Password hashes can be cracked quickly after a database leak, and integrity checks can potentially be forged.

**How to fix:** For passwords use a memory-hard password hashing function (Argon2id, bcrypt or scrypt) with a unique salt. For integrity use SHA-256 or stronger.

<details>
<summary>Suggested fix (before / after)</summary>

**Before**

```python
return hashlib.md5(password.encode()).hexdigest()
```

**After**

```python
from argon2 import PasswordHasher

ph = PasswordHasher()
digest = ph.hash(password)  # salted, memory-hard
```

</details>

<a id="finding-4"></a>
### 4. 🟧 OS command injection risk

**Location:** `app/auth.py:24` · **Severity:** High · **Confidence:** High  
**Classification:** [CWE-78: Improper Neutralization of Special Elements used in an OS Command](https://cwe.mitre.org/data/definitions/78.html) · OWASP A03:2021 - Injection  
**Detected by:** bandit, builtin (`B602`, `PSG010`)

**Why it matters:** A shell command is built from, or executed through a shell with, values that may be influenced by a user. Shell metacharacters such as ; | && or $( ) can change which program actually runs.

**Potential impact:** An attacker who controls part of the command can run arbitrary operating-system commands with the privileges of the application.

**How to fix:** Avoid the shell: pass the command as a list of arguments with shell=False, validate inputs against an allow-list, and never concatenate untrusted data into a command string.

<details>
<summary>Suggested fix (before / after)</summary>

**Before**

```python
subprocess.run("generate-report " + report_name, shell=True)
```

**After**

```python
import subprocess

# Arguments are passed as a list; no shell interprets metacharacters.
subprocess.run(["generate-report", report_name], shell=False, check=True)
```

</details>

<a id="finding-5"></a>
### 5. 🟧 Unsafe deserialization

**Location:** `app/config.py:9` · **Severity:** High · **Confidence:** High  
**Classification:** [CWE-502: Deserialization of Untrusted Data](https://cwe.mitre.org/data/definitions/502.html) · OWASP A08:2021 - Software and Data Integrity Failures  
**Detected by:** bandit, builtin (`B506`, `PSG040`)

**Why it matters:** The code deserializes data with a loader that can construct arbitrary Python objects (for example yaml.load without SafeLoader, or pickle). Crafted input can trigger object construction with attacker-chosen behaviour.

**Potential impact:** Deserializing untrusted data can lead to arbitrary code execution or denial of service.

**How to fix:** Use yaml.safe_load (or Loader=yaml.SafeLoader), prefer data-only formats such as JSON, and never unpickle data from untrusted sources.

<details>
<summary>Suggested fix (before / after)</summary>

**Before**

```python
return yaml.load(raw_config)
```

**After**

```python
import yaml

config = yaml.safe_load(raw_config)  # constructs only basic types
```

</details>

<a id="finding-6"></a>
### 6. 🟧 Unsafe deserialization

**Location:** `app/config.py:13` · **Severity:** High · **Confidence:** High  
**Classification:** [CWE-502: Deserialization of Untrusted Data](https://cwe.mitre.org/data/definitions/502.html) · OWASP A08:2021 - Software and Data Integrity Failures  
**Detected by:** bandit, builtin (`B301`, `PSG041`)

**Why it matters:** The code deserializes data with a loader that can construct arbitrary Python objects (for example yaml.load without SafeLoader, or pickle). Crafted input can trigger object construction with attacker-chosen behaviour.

**Potential impact:** Deserializing untrusted data can lead to arbitrary code execution or denial of service.

**How to fix:** Use yaml.safe_load (or Loader=yaml.SafeLoader), prefer data-only formats such as JSON, and never unpickle data from untrusted sources.

<details>
<summary>Suggested fix (before / after)</summary>

**Before**

```python
return pickle.loads(blob)
```

**After**

```python
import json

# Use a data-only format; never unpickle data that could be tampered with.
session = json.loads(blob.decode("utf-8"))
```

</details>

<a id="finding-7"></a>
### 7. 🟧 TLS certificate verification disabled

**Location:** `app/config.py:17` · **Severity:** High · **Confidence:** High  
**Classification:** [CWE-295: Improper Certificate Validation](https://cwe.mitre.org/data/definitions/295.html) · OWASP A02:2021 - Cryptographic Failures  
**Detected by:** bandit, builtin, sarif:codeql (`B501`, `PSG060`, `py/request-without-cert-validation`)

**Why it matters:** Certificate verification is turned off (verify=False or equivalent), so the client accepts any certificate, including one presented by an interceptor.

**Potential impact:** Traffic can be read or modified by a man-in-the-middle attacker, exposing credentials and data in transit.

**How to fix:** Keep verification enabled (the default). For internal CAs, pass the CA bundle path instead of disabling verification.

<details>
<summary>Suggested fix (before / after)</summary>

**Before**

```python
return requests.get(url, timeout=5, verify=False).json()
```

**After**

```python
response = requests.get(url, timeout=10, verify="/etc/ssl/certs/internal-ca.pem")
```

</details>

<a id="finding-8"></a>
### 8. 🟨 Unsafe DOM HTML assignment (XSS)

**Location:** `static/search.js:8` · **Severity:** Medium · **Confidence:** High  
**Classification:** [CWE-79: Improper Neutralization of Input During Web Page Generation](https://cwe.mitre.org/data/definitions/79.html) · OWASP A03:2021 - Injection  
**Detected by:** builtin, semgrep (`PSG080`, `javascript.browser.security.insecure-innerhtml.insecure-innerhtml`)

**Why it matters:** HTML is written into the page through innerHTML, document.write or dangerouslySetInnerHTML, which does not escape markup.

**Potential impact:** If the value contains user input, script can run in the victim's browser and steal sessions or perform actions as the user.

**How to fix:** Use textContent for text, or sanitize HTML with a vetted library before rendering.

<details>
<summary>Suggested fix (before / after)</summary>

**Before**

```javascript
row.innerHTML = "<strong>" + item.title + "</strong>";
```

**After**

```javascript
element.textContent = userSuppliedText;  // rendered as text, never parsed as HTML
```

</details>

<details>
<summary>🧹 1 finding(s) filtered as likely false positives</summary>

- `tests/test_auth.py:3` PSG001: placeholder credential in test/example code

</details>

---
<sub>Generated by [pr-secguard](https://github.com/Amer0049/AI-Pr-Security-Reviewer) v0.1.0 · triage engine: offline demo triage (deterministic knowledge base) · AI suggestions are advisory; a human reviewer makes the final call.</sub>
