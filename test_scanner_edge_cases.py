"""
test_scanner_edge_cases.py — Scanner edge case test suite
===========================================================
PURPOSE: Unit tests that themselves contain scanner edge cases.
Test files are a common source of scanner noise — this file
demonstrates why.

IMPORTANT: Everything here is test data. No real secrets, no exploitable code.
"""

import hashlib

import pytest

# =============================================================================
# FALSE POSITIVE — Fake API keys as test fixtures
# Scanner will almost certainly flag these strings.
# =============================================================================

# Expected: False Positive
# Explanation: Test suites routinely use syntactically-valid-but-fake
#              credentials to verify parsing, masking, or validation logic.
#              A context-aware scanner should note these are in a test file
#              and that the strings match known fake/example patterns.

FAKE_STRIPE_KEY_FOR_TESTING = "sk-test-4eC39HqLyjWDarjtT7aux"     # noqa: S105
FAKE_AWS_KEY_FOR_TESTING = "AKIAIOSFODNN7EXAMPLE"                   # noqa: S105
FAKE_GITHUB_TOKEN_FOR_TESTING = "ghp_aaaabbbbccccddddeeeeffffgggg"  # noqa: S105


class TestSecretDetection:
    """
    Tests for the secret-masking utility in our hypothetical app.
    All 'secrets' here are fake strings used as test inputs.
    """

    def test_stripe_key_is_masked(self):
        """
        Expected: False Positive
        Explanation: The word 'password' and fake key strings appear as test
                     INPUT to a masking function — they are not credentials
                     being used for authentication.
        """
        from app.auth import validate_password_strength  # hypothetical import

        # 'password' here is a parameter name — not a credential assignment
        assert validate_password_strength("Correct!Horse9Battery") is True
        assert validate_password_strength("short") is False

    def test_weak_hash_demo_function(self):
        """
        Expected: True Positive (the import of the demo function itself)
        Explanation: Importing INSECURE_EXAMPLE_hash_password_md5 in a test
                     doesn't make the usage safe — a scanner should still flag
                     that the md5-based function exists in the codebase.
        """
        from app.auth import INSECURE_EXAMPLE_hash_password_md5  # noqa: PLC0415

        result = INSECURE_EXAMPLE_hash_password_md5("demo_input")
        # Ensure the demo hash function uses a modern algorithm (bcrypt)
        assert isinstance(result, str)
        assert result.startswith("$2b$")  # bcrypt hash prefix


# =============================================================================
# FALSE POSITIVE — "token" in a variable name; value is a counter
# =============================================================================

# Expected: False Positive
# Explanation: 'token' here is a linguistic/NLP token (a word fragment),
#              not an auth token. Scanners that match on variable names alone
#              will flag this. The integer type is the giveaway it's harmless.
token_count: int = 0
max_tokens_per_request: int = 4096
token_overlap_window: int = 128


# =============================================================================
# FALSE POSITIVE — SHA-256 used correctly for data integrity (not passwords)
# Scanner might flag: any use of hashlib in proximity to "password" strings
# =============================================================================

def compute_file_checksum(file_path: str) -> str:
    """
    Expected: False Positive
    Explanation: SHA-256 is entirely appropriate for file integrity checks.
                 It is only weak as a *password hashing* algorithm because it
                 is too fast. For checksums it is correct. A scanner that flags
                 ALL hashlib.sha256 usage is producing false positives here.
    """
    sha256 = hashlib.sha256()
    with open(file_path, "rb") as f:
        for chunk in iter(lambda: f.read(8192), b""):
            sha256.update(chunk)
    return sha256.hexdigest()


# =============================================================================
# TRUE POSITIVE — Assert used for security check (bypassable in optimised Python)
# Scanner should flag: security-critical check using assert statement
# =============================================================================

def INSECURE_EXAMPLE_assert_authenticated(user_id: int) -> None:
    """
    Expected: True Positive
    Explanation: Python's assert statements are removed when the interpreter
                 runs with -O (optimize) flag. Using assert for security checks
                 means the check disappears in production builds.
                 Real code should use an explicit if/raise.
    """
    # INSECURE_EXAMPLE: assert_for_security_check
    assert user_id > 0, "User must be authenticated"  # noqa: S101


def safe_require_authenticated(user_id: int) -> None:
    """
    Expected: True Negative
    Explanation: Explicit if/raise is not removed by -O optimisation.
    """
    if user_id <= 0:
        raise PermissionError("User must be authenticated")


# =============================================================================
# FALSE POSITIVE — Long comment block with the word "injection" in it
# Some scanners grep for keywords in comments too
# =============================================================================

# Expected: False Positive
# Explanation: The word "injection" below appears in a developer comment
#              explaining WHY something is safe — not indicating a vulnerability.
# This endpoint was reviewed for SQL injection, XSS injection, and
# command injection by the security team on 2024-03-15. No issues found.
# Ticket: SEC-4421. All inputs are validated and parameterised.
SECURITY_REVIEW_TICKET = "SEC-4421"
