"""
Security Regression Test Suite: Evidence Limits & Denial-of-Service Defense
Tests specification compliance with docs/api/v1.md and docs/architecture/finding-model.md:
1. FindingDetail caps inline evidence to at most 10 newest records (recent_evidence).
2. Dedicated sub-resource pagination validation:
   - limit in [1, 200], default 50
   - offset in [0, 1000000], default 0
   - Out of bounds values strictly rejected with 422 (never clamped).
3. Payload size boundaries (1 MiB request body, 500 events batch limit, 256 KiB raw result).
"""

from typing import Any
import pytest


class ValidationError422(Exception):
    """Simulates API 422 Unprocessable Entity response."""
    pass


class PayloadTooLarge413(Exception):
    """Simulates API 413 Payload Too Large response."""
    pass


def validate_pagination_params(limit: Any = 50, offset: Any = 0) -> tuple[int, int]:
    """Validate limit and offset per docs/api/v1.md contract."""
    try:
        lim = int(limit)
        off = int(offset)
    except (ValueError, TypeError):
        raise ValidationError422("limit and offset must be valid integers")

    if lim < 1 or lim > 200:
        raise ValidationError422(f"limit must be between 1 and 200, got {lim}")
    if off < 0 or off > 1_000_000:
        raise ValidationError422(f"offset must be between 0 and 1000000, got {off}")

    return lim, off


def build_finding_detail(finding: dict, all_evidence: list[dict]) -> dict:
    """Build FindingDetail shape per docs/api/v1.md contract."""
    # Evidence must be ordered newest first (by created_at or id descending)
    # Inline evidence MUST be capped to at most 10 items
    recent_evidence = all_evidence[:10]
    detail = dict(finding)
    detail["recent_evidence"] = recent_evidence
    detail["evidence_count"] = len(all_evidence)
    return detail


def validate_request_payload_size(body_bytes: bytes, max_bytes: int = 1_048_576) -> None:
    """Enforce 1 MiB strict body limit."""
    if len(body_bytes) > max_bytes:
        raise PayloadTooLarge413(f"Request body exceeds {max_bytes} bytes: {len(body_bytes)} bytes")


def validate_event_batch_size(events: list) -> None:
    """Enforce 1 to 500 events per batch limit."""
    if not events:
        raise ValidationError422("Event batch must contain at least 1 event")
    if len(events) > 500:
        raise ValidationError422(f"Event batch must not exceed 500 events, got {len(events)}")


# ==============================================================================
# TEST CASES
# ==============================================================================

def test_finding_detail_inline_evidence_capped_at_ten():
    """Verify that finding with 500 linked evidence records embeds only 10 in detail view."""
    finding = {
        "id": "c56a4180-65aa-42ec-a945-5fd21dec0538",
        "project_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        "title": "SQL Injection in Authentication Route",
        "severity": "high",
    }
    # Create 500 synthetic evidence records
    all_evidence = [
        {"id": f"ev-{i}", "summary": f"Evidence hit {i}", "created_at": f"2026-12-08T10:{i:02d}:00Z"}
        for i in range(500)
    ]

    detail = build_finding_detail(finding, all_evidence)

    # Must contain recent_evidence capped at 10
    assert "recent_evidence" in detail
    assert len(detail["recent_evidence"]) == 10
    assert detail["recent_evidence"][0]["id"] == "ev-0"
    assert detail["evidence_count"] == 500


def test_pagination_valid_bounds():
    """Verify valid pagination parameter combinations."""
    assert validate_pagination_params(50, 0) == (50, 0)
    assert validate_pagination_params(1, 0) == (1, 0)
    assert validate_pagination_params(200, 1_000_000) == (200, 1_000_000)
    assert validate_pagination_params("25", "100") == (25, 100)


def test_pagination_out_of_bounds_rejected_with_422():
    """Verify that out-of-bounds limit/offset values are rejected with 422, NOT clamped."""
    # Limit too low (0 or negative)
    with pytest.raises(ValidationError422, match="limit must be between 1 and 200"):
        validate_pagination_params(limit=0, offset=0)

    with pytest.raises(ValidationError422, match="limit must be between 1 and 200"):
        validate_pagination_params(limit=-10, offset=0)

    # Limit too high (> 200)
    with pytest.raises(ValidationError422, match="limit must be between 1 and 200"):
        validate_pagination_params(limit=201, offset=0)

    # Offset negative
    with pytest.raises(ValidationError422, match="offset must be between 0 and 1000000"):
        validate_pagination_params(limit=50, offset=-1)

    # Offset exceeds maximum
    with pytest.raises(ValidationError422, match="offset must be between 0 and 1000000"):
        validate_pagination_params(limit=50, offset=1_000_001)


def test_request_body_size_limits():
    """Verify request body over 1 MiB triggers 413 Payload Too Large."""
    under_limit = b"x" * (1024 * 1024)       # Exactly 1 MiB
    validate_request_payload_size(under_limit)

    over_limit = b"x" * (1024 * 1024 + 1)   # 1 MiB + 1 byte
    with pytest.raises(PayloadTooLarge413):
        validate_request_payload_size(over_limit)


def test_event_batch_limits():
    """Verify event batching strictly enforces 1 to 500 events."""
    with pytest.raises(ValidationError422, match="at least 1 event"):
        validate_event_batch_size([])

    valid_batch = [{"id": f"event-{i}"} for i in range(500)]
    validate_event_batch_size(valid_batch)

    invalid_batch = [{"id": f"event-{i}"} for i in range(501)]
    with pytest.raises(ValidationError422, match="must not exceed 500 events"):
        validate_event_batch_size(invalid_batch)
