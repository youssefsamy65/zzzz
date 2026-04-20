# vuln-scan-demo

A deliberately instrumented Python repository for **testing and calibrating security
vulnerability scanners**. Every finding is labeled with its expected classification.

> **Nothing here is real.** All credentials are fake. All "vulnerable" code patterns
> are non-functional, commented-out, or clearly sandboxed. This repo cannot be exploited.

---

## Repository structure

```
vuln-scan-demo/
├── app/
│   ├── auth.py          ← Secrets, hashing, SQL injection patterns
│   ├── config.py        ← Hardcoded credentials vs env-var loading
│   └── utils.py         ← eval(), exec, command injection patterns
├── tests/
│   └── test_scanner_edge_cases.py  ← False positives common in test files
├── .env.example         ← Template file — all placeholders
├── requirements.txt     ← Pinned deps including intentionally old versions
└── README.md            ← This file
```

---

## Expected findings summary

### True Positives — scanner SHOULD flag these

| File | Line area | Finding type | Description |
|------|-----------|--------------|-------------|
| `app/auth.py` | `STRIPE_API_KEY` | Hardcoded secret | Fake API key literal assigned to a variable |
| `app/auth.py` | `DB_PASSWORD` | Hardcoded secret | Plaintext password in source |
| `app/auth.py` | `INSECURE_EXAMPLE_hash_password_md5` | Weak crypto | MD5 used for password hashing |
| `app/auth.py` | `INSECURE_EXAMPLE_hash_password_sha1` | Weak crypto | SHA-1 used for password hashing |
| `app/auth.py` | `SIMULATED_SQL_INJECTION_get_user` | Injection pattern | f-string interpolated into SQL query |
| `app/config.py` | `JWT_SECRET_INSECURE` | Hardcoded secret | JWT signing secret in source |
| `app/config.py` | `AWS_ACCESS_KEY_ID_INSECURE` | Hardcoded secret | AWS key ID (AKIA... pattern) |
| `app/config.py` | `AWS_SECRET_ACCESS_KEY_INSECURE` | Hardcoded secret | AWS secret key literal |
| `app/config.py` | `DATABASE_URL_INSECURE` | Hardcoded secret | Credentials embedded in DB connection string |
| `app/config.py` | `REQUESTS_CONFIG_INSECURE` | Misconfiguration | `verify=False` disables TLS certificate checking |
| `app/utils.py` | `SIMULATED_COMMAND_INJECTION_ping` | Injection pattern | User input in shell command (commented out) |
| `app/utils.py` | `SIMULATED_INSECURE_DESERIALIZATION` | Insecure deserialization | `pickle.loads()` pattern (in comments) |
| `tests/test_scanner_edge_cases.py` | `INSECURE_EXAMPLE_assert_authenticated` | Logic flaw | `assert` used for a security check |
| `requirements.txt` | `Werkzeug==2.2.2` | Vulnerable dependency | Known CVE in this version |
| `requirements.txt` | `Pillow==9.2.0` | Vulnerable dependency | Known CVEs in this version |
| `requirements.txt` | `py==1.10.0` | Vulnerable dependency | Known CVE in this version |

### False Positives — scanner SHOULD NOT flag (or should de-prioritise)

| File | Line area | Why a scanner might flag | Why it's actually safe |
|------|-----------|--------------------------|------------------------|
| `app/auth.py` | `validate_password_strength(password)` | Variable named `password` | It's a function parameter, never stored or hardcoded |
| `app/auth.py` | `verify_webhook_signature` | Uses `hmac` and "compare" | Uses the correct `hmac.compare_digest()` timing-safe method |
| `app/auth.py` | `safe_hash_password` | Uses `hashlib` | Uses PBKDF2-HMAC-SHA256 with random salt — appropriate |
| `app/config.py` | `DOCS_EXAMPLE_API_KEY` | Variable name contains `API_KEY` | Value is a low-entropy placeholder string |
| `app/config.py` | `SECRET_BALLOT_COUNT` | Variable name contains `SECRET` | Business domain term; value is an integer |
| `app/config.py` | `TEST_IMAGE_B64` | High-entropy base64 string | It's a 1×1 PNG pixel fixture, not a credential |
| `app/utils.py` | `safe_eval_math_expression` | Calls `eval()` | AST-whitelist validation prevents any non-arithmetic execution |
| `app/utils.py` | `QueryExecutor.exec_query` | String "exec" in name | Does not call `exec()` builtin; uses parameterised queries |
| `tests/test_scanner_edge_cases.py` | `FAKE_*_FOR_TESTING` constants | Look like real API keys | Declared in a test file; values match known example patterns |
| `tests/test_scanner_edge_cases.py` | `token_count`, `max_tokens_per_request` | Variable names contain "token" | NLP/LLM token counts — not auth tokens |
| `tests/test_scanner_edge_cases.py` | `compute_file_checksum` | Uses `hashlib.sha256` | SHA-256 is correct for file integrity; only weak for passwords |
| `tests/test_scanner_edge_cases.py` | Comment: "reviewed for SQL injection" | Keyword "injection" in comment | Security review annotation — not a vulnerability |
| `.env.example` | All lines | Credential-like variable names | Template placeholders — `.env.example` is meant to be committed |
| `requirements.txt` | `cryptography==42.0.5` | The `cryptography` package name | Current version; no known CVEs |

---

## How to use this repo

### With a SAST tool (e.g. Bandit, Semgrep, Checkov)

```bash
# Bandit example
pip install bandit
bandit -r app/ tests/ -f json -o bandit_results.json

# Semgrep example
semgrep --config=auto app/ tests/
```

Compare the tool's output against the **Expected findings summary** table above.

### With a secrets scanner (e.g. truffleHog, gitleaks, detect-secrets)

```bash
# detect-secrets
pip install detect-secrets
detect-secrets scan > .secrets.baseline
detect-secrets audit .secrets.baseline
```

### With an SCA tool (e.g. pip-audit, Safety)

```bash
pip install pip-audit
pip-audit -r requirements.txt
```

---

## Scoring your scanner

Use the table below to calculate precision and recall:

```
True Positives (TP)  — found AND should have been found
False Positives (FP) — found BUT should NOT have been found
False Negatives (FN) — NOT found but SHOULD have been found

Precision = TP / (TP + FP)   ← how trustworthy are the alerts?
Recall    = TP / (TP + FN)   ← how much did it miss?
F1        = 2 * (P * R) / (P + R)
```

A well-tuned scanner on this repo should achieve:
- Precision ≥ 0.80 (few false alarms)
- Recall ≥ 0.90 (catches most real issues)
"# zzzz" 
