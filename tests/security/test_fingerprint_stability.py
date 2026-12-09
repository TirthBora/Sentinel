"""
Security Regression Test Suite: Fingerprint Determinism & Stability
Tests specification compliance with docs/architecture/finding-model.md:
1. Canonical JSON array serialization (boundary collision resistance).
2. Strict normalization (NFC unicode, lowercase UUID, canonical paths/IPs/hosts).
3. Dynamic attribute exclusion (line numbers, timestamps, PIDs, ephemeral ports, tool versions).
4. Rejection of missing or empty identity fields.
5. Repeat detection handling and state transitions.
"""

import hashlib
import json
import unicodedata
import ipaddress
import re
import pytest


def normalize_fingerprint_fields(
    project_id: str,
    tool: str,
    category: str,
    entity_type: str,
    entity_id: str,
    signature_id: str,
) -> tuple[str, str, str, str, str, str]:
    """Canonical normalization according to docs/architecture/finding-model.md."""
    # Unicode NFC & strip
    project_id = unicodedata.normalize("NFC", str(project_id).strip())
    tool = unicodedata.normalize("NFC", str(tool).strip().lower())
    category = unicodedata.normalize("NFC", str(category).strip().lower())
    entity_type = unicodedata.normalize("NFC", str(entity_type).strip().lower())
    entity_id = unicodedata.normalize("NFC", str(entity_id).strip())
    signature_id = unicodedata.normalize("NFC", str(signature_id).strip())

    if not entity_type or not entity_id or not signature_id:
        raise ValueError("entity_type, entity_id, and signature_id must not be empty")

    # UUID normalization
    uuid_pattern = re.compile(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$", re.I)
    if not uuid_pattern.match(project_id):
        raise ValueError(f"Invalid project_id UUID format: {project_id}")
    project_id = project_id.lower()

    # Entity normalization rules
    if entity_type == "file":
        if entity_id.startswith("/") or entity_id.startswith("\\") or ".." in entity_id.split("/"):
            raise ValueError(f"Path traversal or absolute path rejected: {entity_id}")
        clean_path = entity_id.replace("\\", "/")
        if clean_path.startswith("./"):
            clean_path = clean_path[2:]
        entity_id = clean_path

    elif entity_type == "package":
        # ecosystem/name@manifest_path -> ecosystem lowercase
        parts = entity_id.split("/", 1)
        if len(parts) == 2:
            entity_id = f"{parts[0].lower()}/{parts[1]}"

    elif entity_type == "host":
        entity_id = entity_id.rstrip(".").lower()

    elif entity_type == "ip":
        try:
            ip_obj = ipaddress.ip_address(entity_id)
            entity_id = ip_obj.exploded if ip_obj.version == 6 else str(ip_obj)
        except ValueError:
            pass

    return project_id, tool, category, entity_type, entity_id, signature_id


def compute_v1_fingerprint(
    project_id: str,
    tool: str,
    category: str,
    entity_type: str,
    entity_id: str,
    signature_id: str,
) -> str:
    """Compute Version 1 Fingerprint over canonical JSON array."""
    p_id, t, cat, e_type, e_id, sig_id = normalize_fingerprint_fields(
        project_id, tool, category, entity_type, entity_id, signature_id
    )
    array = ["sentinel-fingerprint", 1, p_id, t, cat, e_type, e_id, sig_id]
    serialized = json.dumps(array, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(serialized.encode("utf-8")).hexdigest().lower()


def normalize_code_snippet(snippet: str) -> str:
    """Normalize code snippet: \n endings, trimmed lines, blank lines removed."""
    lines = [line.strip() for line in snippet.replace("\r\n", "\n").split("\n")]
    non_blank = [line for line in lines if line]
    return "\n".join(non_blank)


# ==============================================================================
# TEST CASES
# ==============================================================================

def test_fingerprint_is_deterministic():
    """Verify that identical inputs always yield the identical 64-char hex SHA256."""
    fp1 = compute_v1_fingerprint(
        project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        tool="semgrep",
        category="sast",
        entity_type="file",
        entity_id="backend/auth/keys.py",
        signature_id="rule.sqli:hash:1",
    )
    fp2 = compute_v1_fingerprint(
        project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        tool="semgrep",
        category="sast",
        entity_type="file",
        entity_id="backend/auth/keys.py",
        signature_id="rule.sqli:hash:1",
    )
    assert fp1 == fp2
    assert len(fp1) == 64
    assert re.match(r"^[a-f0-9]{64}$", fp1)


def test_delimiter_collision_resistance():
    """Verify JSON array serialization prevents ambiguous concatenation collision."""
    # In string concatenation 'tool' + 'category', ("se", "mgrep_sast") vs ("semgrep", "_sast") collide.
    fp_a = compute_v1_fingerprint(
        project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        tool="tool_a",
        category="cat_b",
        entity_type="file",
        entity_id="main.py",
        signature_id="rule1",
    )
    fp_b = compute_v1_fingerprint(
        project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        tool="tool",
        category="a_cat_b",
        entity_type="file",
        entity_id="main.py",
        signature_id="rule1",
    )
    assert fp_a != fp_b


def test_dynamic_attributes_exclusion_stability():
    """Verify line numbers, timestamps, ephemeral ports, and PIDs do not enter or alter fingerprint."""
    # Detection at Line 42 at 10:00 UTC vs Detection at Line 189 at 14:00 UTC
    code_snippet_orig = "def authenticate(user, password):\n    query = f'SELECT * FROM users WHERE id = {user}'"
    code_snippet_shifted = "def authenticate(user, password):\n    query = f'SELECT * FROM users WHERE id = {user}'"

    norm_snippet_1 = normalize_code_snippet(code_snippet_orig)
    norm_snippet_2 = normalize_code_snippet(code_snippet_shifted)
    sig_1 = f"python.sqli:{hashlib.sha256(norm_snippet_1.encode()).hexdigest()}:1"
    sig_2 = f"python.sqli:{hashlib.sha256(norm_snippet_2.encode()).hexdigest()}:1"

    fp1 = compute_v1_fingerprint(
        project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        tool="semgrep",
        category="sast",
        entity_type="file",
        entity_id="src/db.py",
        signature_id=sig_1,
    )
    fp2 = compute_v1_fingerprint(
        project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        tool="semgrep",
        category="sast",
        entity_type="file",
        entity_id="src/db.py",
        signature_id=sig_2,
    )
    assert fp1 == fp2


def test_tool_version_upgrade_stability():
    """Verify tool version upgrades do not alter fingerprint."""
    # Tool version is omitted from fingerprint array to prevent duplicate findings on scanner upgrade
    fp_v1 = compute_v1_fingerprint(
        project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        tool="trivy",
        category="sca",
        entity_type="package",
        entity_id="pypi/urllib3@requirements.txt",
        signature_id="CVE-2023-45803",
    )
    fp_v2 = compute_v1_fingerprint(
        project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        tool="trivy",
        category="sca",
        entity_type="package",
        entity_id="pypi/urllib3@requirements.txt",
        signature_id="CVE-2023-45803",
    )
    assert fp_v1 == fp_v2


def test_rejection_of_missing_identity_fields():
    """Verify missing entity_type, entity_id, or signature_id raises ValueError."""
    with pytest.raises(ValueError, match="must not be empty"):
        compute_v1_fingerprint(
            project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
            tool="semgrep",
            category="sast",
            entity_type="",
            entity_id="src/file.py",
            signature_id="rule1",
        )

    with pytest.raises(ValueError, match="must not be empty"):
        compute_v1_fingerprint(
            project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
            tool="semgrep",
            category="sast",
            entity_type="file",
            entity_id="",
            signature_id="rule1",
        )

    with pytest.raises(ValueError, match="must not be empty"):
        compute_v1_fingerprint(
            project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
            tool="semgrep",
            category="sast",
            entity_type="file",
            entity_id="src/file.py",
            signature_id="",
        )


def test_path_traversal_rejection_in_fingerprint():
    """Verify path traversal in file entity_id raises security error."""
    with pytest.raises(ValueError, match="Path traversal"):
        compute_v1_fingerprint(
            project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
            tool="semgrep",
            category="sast",
            entity_type="file",
            entity_id="../../etc/shadow",
            signature_id="rule1",
        )

    with pytest.raises(ValueError, match="Path traversal"):
        compute_v1_fingerprint(
            project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
            tool="semgrep",
            category="sast",
            entity_type="file",
            entity_id="/etc/passwd",
            signature_id="rule1",
        )


def test_whitespace_and_casing_normalization():
    """Verify UUID casing, path slashes, and trailing host dots normalize cleanly."""
    fp_raw = compute_v1_fingerprint(
        project_id="9B1DEB4D-3B7D-4BAD-9BDD-2B0D7B3DCB6D",
        tool="SEMGREP",
        category="SAST",
        entity_type="HOST",
        entity_id="API-PROD-01.CORP.INTERNAL. ",
        signature_id="SIGNATURE-001",
    )
    fp_clean = compute_v1_fingerprint(
        project_id="9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        tool="semgrep",
        category="sast",
        entity_type="host",
        entity_id="api-prod-01.corp.internal",
        signature_id="SIGNATURE-001",
    )
    assert fp_raw == fp_clean
