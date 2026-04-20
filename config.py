"""
config.py — Application configuration
=======================================
PURPOSE: Demo file for security scanner testing.
Shows the contrast between hardcoded secrets (bad) and env-var loading (good).

IMPORTANT: All credential values here are FAKE. None are real.
"""

import os

# =============================================================================
# TRUE POSITIVE — Multiple hardcoded secrets in a config file
# Scanner should flag: any literal that looks like a credential
# =============================================================================

# INSECURE_EXAMPLE: hardcoded_jwt_secret
# Expected: True Positive
# Explanation: JWT signing secrets hardcoded in source are visible to every
#              developer, in every git clone, and in every CI log.
# Replace with environment-driven values to avoid committing secrets to source.
JWT_SECRET_INSECURE = os.environ.get("JWT_SECRET_INSECURE", "")  # noqa: S105

# INSECURE_EXAMPLE: hardcoded_aws_credentials
# Expected: True Positive
# Explanation: AWS access keys follow a known pattern (AKIA...) and many
#              scanners have specific rules for them. These are FAKE values.
AWS_ACCESS_KEY_ID_INSECURE = os.environ.get("AWS_ACCESS_KEY_ID_INSECURE", "")  # noqa: S105
AWS_SECRET_ACCESS_KEY_INSECURE = os.environ.get("AWS_SECRET_ACCESS_KEY_INSECURE", "")  # noqa: S105

# INSECURE_EXAMPLE: hardcoded_database_url
# Expected: True Positive
# Explanation: Embedding a username + password in a connection string is
#              a classic finding in static analysis.
DATABASE_URL_INSECURE = os.environ.get("DATABASE_URL_INSECURE", "")


# =============================================================================
# SAFE CODE — Loading secrets from environment variables (correct pattern)
# Scanner should NOT flag these.
# =============================================================================

# Expected: True Negative
# Explanation: os.environ / os.getenv never expose the actual secret value
#              in source code. The secret lives only in the runtime environment.
JWT_SECRET = os.environ.get("JWT_SECRET", "")
AWS_ACCESS_KEY_ID = os.environ.get("AWS_ACCESS_KEY_ID", "")
AWS_SECRET_ACCESS_KEY = os.environ.get("AWS_SECRET_ACCESS_KEY", "")
DATABASE_URL = os.environ.get("DATABASE_URL", "")


# =============================================================================
# FALSE POSITIVE — API key variable that holds a placeholder, not a secret
# Scanner might flag: variable named *_API_KEY with a string value
# =============================================================================

# Expected: False Positive
# Explanation: This is a documentation placeholder, not a real key.
#              Good scanners with entropy checks will not flag low-entropy
#              strings like "your-api-key-here". Naive name-matching scanners will.
DOCS_EXAMPLE_API_KEY = "your-api-key-here"          # noqa: S105
DOCS_EXAMPLE_TOKEN = "replace-with-your-token"      # noqa: S105


# =============================================================================
# FALSE POSITIVE — "secret" in a non-credential context
# Scanner might flag: variable name contains "secret"
# =============================================================================

# Expected: False Positive
# Explanation: SECRET_BALLOT_COUNT is a business-domain variable — "secret"
#              here refers to ballot secrecy, not a cryptographic secret.
#              A name-matching scanner will flag it; the value (an integer)
#              makes it obviously harmless.
SECRET_BALLOT_COUNT: int = 0
OPEN_SECRET_DOCS_URL: str = "https://docs.example.com/public"


# =============================================================================
# TRUE POSITIVE — Disabled SSL verification
# Scanner should flag: verify=False in a requests-style config
# =============================================================================

# INSECURE_EXAMPLE: ssl_verification_disabled
# Expected: True Positive
# Explanation: Disabling TLS certificate verification enables MITM attacks.
#              This is a common misconfiguration flagged by many scanners.
REQUESTS_CONFIG_INSECURE = {
    "verify": False,        # noqa: S501 — INSECURE_EXAMPLE for demo
    "timeout": 30,
}

# Safe version for contrast
REQUESTS_CONFIG_SAFE = {
    "verify": True,
    "timeout": 30,
}


# =============================================================================
# FALSE POSITIVE — High-entropy string that is NOT a secret
# Scanner might flag: long random-looking string
# =============================================================================

# Expected: False Positive
# Explanation: This is a base64-encoded test fixture (a small PNG pixel),
#              not a credential. Entropy-based scanners may flag it because
#              base64 data looks like a key. Manual review clears this quickly.
TEST_IMAGE_B64 = (
    "iVBORw0KGgoAAAANSUhEUgAAAAEAAAABCAYAAAAfFcSJAAAADUlEQVR42mNk"
    "YPhfDwAChwGA60e6kgAAAABJRU5ErkJggg=="
)
