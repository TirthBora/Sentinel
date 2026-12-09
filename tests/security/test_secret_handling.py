"""
Security Regression Test Suite: Cryptographic Pseudonymization & Secret Handling
Tests specification compliance with docs/decisions/0005-pseudonymization.md and docs/architecture/finding-model.md:
1. HMAC-SHA256 keyed construction (prevents dictionary guessing of low-entropy secrets).
2. Project scoping (same secret in different projects yields unrelated tokens; zero cross-tenant leakage).
3. Secret finding fingerprint separation (routine pseudonym rotation does not re-duplicate secret findings).
4. Key versioning and rotation semantics.
5. Ingestion redaction regex/tokenization verification.
"""

import base64
import hashlib
import hmac
import json
import re
import pytest


def compute_pseudonym(
    key_version: int,
    key_bytes: bytes,
    project_id: str,
    kind: str,
    secret_value: str,
) -> str:
    """Canonical pseudonym construction per ADR 0005."""
    message_array = ["sentinel-pseudonym", 1, str(project_id).strip().lower(), str(kind).strip().lower(), str(secret_value)]
    serialized_message = json.dumps(message_array, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    mac = hmac.new(key_bytes, serialized_message, hashlib.sha256).hexdigest()[:32]
    return f"REDACTED:{key_version}:{kind}:{mac}"


def compute_secret_fingerprint_token(
    fingerprint_key_bytes: bytes,
    project_id: str,
    kind: str,
    secret_value: str,
) -> str:
    """Canonical secret fingerprint token per ADR 0005."""
    message_array = ["sentinel-secret-fingerprint", 1, str(project_id).strip().lower(), str(kind).strip().lower(), str(secret_value)]
    serialized_message = json.dumps(message_array, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    mac = hmac.new(fingerprint_key_bytes, serialized_message, hashlib.sha256).hexdigest()[:32]
    return mac


def redact_text_secrets(
    text: str,
    project_id: str,
    key_version: int,
    key_bytes: bytes,
) -> str:
    """Simulate ingestion-time secret detection and HMAC redaction pipeline."""
    # Synthetic token detector patterns (without using live provider prefixes)
    patterns = [
        ("sentinel_api_key", re.compile(r"\b(snt_sec_[0-9a-zA-Z]{24,})\b")),
        ("mock_credential", re.compile(r"\b(test_secret_val_[0-9a-zA-Z]{16,})\b")),
        ("bearer_token", re.compile(r"(?i)\bbearer\s+([A-Za-z0-9_\-\.]{20,})\b")),
    ]
    redacted = text
    for kind, regex in patterns:
        def replace_fn(match):
            secret_val = match.group(1)
            token = compute_pseudonym(key_version, key_bytes, project_id, kind, secret_val)
            return match.group(0).replace(secret_val, token)
        redacted = regex.sub(replace_fn, redacted)
    return redacted


# ==============================================================================
# TEST CASES
# ==============================================================================

@pytest.fixture
def test_keys():
    """Deterministic cryptographic test keys (at least 32 bytes)."""
    return {
        "v1": b"sentinel_server_pseudonym_key_v1_32bytes!!",
        "v2": b"sentinel_server_pseudonym_key_v2_32bytes!!",
        "fingerprint": b"sentinel_server_fingerprint_key_32bytes!",
    }


def test_pseudonym_uses_keyed_hmac_not_plain_sha256(test_keys):
    """Verify that pseudonymization is keyed; unkeyed or plain SHA256 is forbidden."""
    secret = "dummy_synthetic_secret_token_value_abc123"
    pid = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"

    token_k1 = compute_pseudonym(1, test_keys["v1"], pid, "api_key", secret)
    token_k2 = compute_pseudonym(1, test_keys["v2"], pid, "api_key", secret)

    # Different server keys must produce completely different pseudonyms
    assert token_k1 != token_k2
    assert token_k1.startswith("REDACTED:1:api_key:")
    assert len(token_k1.split(":")[-1]) == 32

    # Verify not equal to naive sha256(secret)
    naive_hash = hashlib.sha256(secret.encode()).hexdigest()[:32]
    assert naive_hash not in token_k1


def test_project_boundary_isolation_prevents_cross_tenant_leakage(test_keys):
    """Verify that identical secrets in Project A and Project B produce unrelated tokens."""
    shared_secret = "dummy_shared_api_secret_token_456789"
    project_a = "11111111-1111-1111-1111-111111111111"
    project_b = "22222222-2222-2222-2222-222222222222"

    token_a = compute_pseudonym(1, test_keys["v1"], project_a, "api_key", shared_secret)
    token_b = compute_pseudonym(1, test_keys["v1"], project_b, "api_key", shared_secret)

    # Must not match across projects
    assert token_a != token_b


def test_fingerprint_key_separation_preserves_stability_on_pseudonym_rotation(test_keys):
    """Verify that rotating pseudonym key does NOT alter secret finding fingerprint."""
    secret = "dummy_credential_secret_string_778899"
    pid = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"

    # In Year 1 (Pseudonym key v1)
    pseudonym_v1 = compute_pseudonym(1, test_keys["v1"], pid, "credential", secret)
    fp_sig_v1 = compute_secret_fingerprint_token(test_keys["fingerprint"], pid, "credential", secret)

    # In Year 2 (Pseudonym key rotated to v2)
    pseudonym_v2 = compute_pseudonym(2, test_keys["v2"], pid, "credential", secret)
    fp_sig_v2 = compute_secret_fingerprint_token(test_keys["fingerprint"], pid, "credential", secret)

    # Pseudonyms change across rotation
    assert pseudonym_v1 != pseudonym_v2
    assert pseudonym_v1.startswith("REDACTED:1:credential:")
    assert pseudonym_v2.startswith("REDACTED:2:credential:")

    # Fingerprint signature MUST remain identical so existing finding is updated, not duplicated
    assert fp_sig_v1 == fp_sig_v2


def test_redaction_pipeline_removes_raw_secret_from_text(test_keys):
    """Verify that log/code excerpts with credentials have raw secrets fully redacted."""
    raw_log = '2026-12-08T10:00:00Z auth_failed for key snt_sec_11223344556677889900aabb with test_secret_val_abcdef0123456789'
    pid = "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d"

    clean_log = redact_text_secrets(raw_log, pid, 1, test_keys["v1"])

    # Raw secrets must be completely absent from clean log
    assert "snt_sec_11223344556677889900aabb" not in clean_log
    assert "test_secret_val_abcdef0123456789" not in clean_log

    # Redaction tokens must be present with valid structure
    assert "REDACTED:1:sentinel_api_key:" in clean_log
    assert "REDACTED:1:mock_credential:" in clean_log
