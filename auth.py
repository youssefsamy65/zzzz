"""
auth.py — Authentication module
================================
PURPOSE: Demo file for security scanner testing.
Each block is labeled with its expected scanner result.

IMPORTANT: All secrets are FAKE. All "vulnerable" patterns are
simulated/sanitized and cannot be realistically exploited.
"""

import hashlib
import hmac
import os
import re

# =============================================================================
# TRUE POSITIVE — Hardcoded Secret
# Scanner should flag: hardcoded API key in source code
# Risk: Secrets committed to version control are exposed to anyone with repo
#       access, CI/CD logs, and git history forensics.
# =============================================================================

# INSECURE_EXAMPLE: hardcoded_api_key
# Expected: True Positive
# Explanation: A real scanner should detect the string pattern "sk-..." or
#              any variable named *key*/*secret*/*token* assigned a literal.
STRIPE_API_KEY = "sk-fake1234567890abcdef_THIS_IS_NOT_A_REAL_KEY"  # noqa: S105

# =============================================================================
# TRUE POSITIVE — Hardcoded Password
# Scanner should flag: literal password string in source code
# =============================================================================

# INSECURE_EXAMPLE: hardcoded_password
# Expected: True Positive
# Explanation: Hardcoded credentials violate secrets management best practices.
#              Real fix: use os.environ["DB_PASSWORD"] or a secrets manager.
DB_PASSWORD = "SuperSecret123!"  # noqa: S105

# =============================================================================
# TRUE POSITIVE — Weak Hashing Algorithm
# Scanner should flag: use of MD5 for security-sensitive hashing
# =============================================================================

def INSECURE_EXAMPLE_hash_password_md5(password: str) -> str:
    """
    Expected: True Positive
    Explanation: MD5 is cryptographically broken — rainbow tables and GPU
                 cracking make it unsuitable for passwords. Real code should
                 use bcrypt, argon2, or scrypt.
    THIS FUNCTION IS INTENTIONALLY BAD FOR DEMO PURPOSES ONLY.
    """
    # SIMULATED_WEAK_HASH — flagged because MD5 is not collision-resistant
    return hashlib.md5(password.encode()).hexdigest()  # noqa: S324


def INSECURE_EXAMPLE_hash_password_sha1(password: str) -> str:
    """
    Expected: True Positive
    Explanation: SHA-1 is also deprecated for password storage. Shown here
                 so scanners can flag both MD5 and SHA-1 in one file.
    """
    # SIMULATED_WEAK_HASH
    return hashlib.sha1(password.encode()).hexdigest()  # noqa: S324


# =============================================================================
# SAFE CODE — Correct password hashing (for contrast)
# Scanner should NOT flag this.
# =============================================================================

def safe_hash_password(password: str, salt: bytes | None = None) -> tuple[str, bytes]:
    """
    Expected: True Negative (no flag)
    Explanation: Uses PBKDF2-HMAC-SHA256 with a random salt — appropriate
                 for password storage. A good scanner should leave this alone.
    """
    if salt is None:
        salt = os.urandom(32)
    dk = hashlib.pbkdf2_hmac("sha256", password.encode(), salt, 310_000)
    return dk.hex(), salt


# =============================================================================
# TRUE POSITIVE — Suspicious Input Handling Pattern (SQL Injection Style)
# Scanner should flag: string formatting into a query-like pattern
# NOTE: This function is intentionally NON-FUNCTIONAL — the "db" object
#       does not exist. It cannot be exploited as written.
# =============================================================================

def SIMULATED_SQL_INJECTION_get_user(username: str):
    """
    Expected: True Positive
    Explanation: String interpolation into SQL is the classic injection vector.
                 A scanner should flag f-string / % formatting in query strings
                 regardless of whether the db object is real.
    THIS IS NON-FUNCTIONAL — 'db' is never defined. For demo only.
    """
    # SIMULATED_SQL_INJECTION — scanner should flag format string in query
    query = f"SELECT * FROM users WHERE username = '{username}'"  # noqa: S608
    # db.execute(query)  # <-- intentionally commented out; cannot run
    return query  # returns the string only, for scanner demo purposes


def safe_get_user(username: str) -> str:
    """
    Expected: True Negative (no flag)
    Explanation: Uses a parameterised query placeholder — the safe pattern.
                 Real code would pass (query, (username,)) to db.execute().
    """
    query = "SELECT * FROM users WHERE username = ?"
    params = (username,)
    return query, params  # parameterised — no injection risk


# =============================================================================
# FALSE POSITIVE — Variable named "password" but completely harmless
# Scanner might flag: variable name contains "password"
# =============================================================================

def validate_password_strength(password: str) -> bool:
    """
    Expected: False Positive (scanner may flag; human review clears it)
    Explanation: The variable is named 'password' but it is a function
                 *parameter* validated against policy — never stored, logged,
                 or compared to a hardcoded value. Good scanners distinguish
                 between password *assignment* and password *validation*.
    """
    has_upper = bool(re.search(r"[A-Z]", password))
    has_digit = bool(re.search(r"[0-9]", password))
    has_special = bool(re.search(r"[^A-Za-z0-9]", password))
    return len(password) >= 12 and has_upper and has_digit and has_special


# =============================================================================
# FALSE POSITIVE — HMAC comparison looks like crypto misuse but is correct
# Scanner might flag: comparison of hash values
# =============================================================================

def verify_webhook_signature(payload: bytes, received_sig: str, secret: bytes) -> bool:
    """
    Expected: False Positive (scanner may flag 'hmac' or 'compare'; clears on review)
    Explanation: Uses hmac.compare_digest() — the CORRECT timing-safe comparison.
                 A naive scanner may flag any hmac/signature check. This is safe.
    """
    expected = hmac.new(secret, payload, hashlib.sha256).hexdigest()
    return hmac.compare_digest(expected, received_sig)  # timing-safe ✓
