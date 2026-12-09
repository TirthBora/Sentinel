"""Checks on the shared contracts. No product code exists yet, so only the files are tested."""

import hashlib
import json
from pathlib import Path

import pytest
from jsonschema import Draft7Validator, FormatChecker

CONTRACTS = Path(__file__).resolve().parents[2] / "shared" / "contracts"
SCHEMA = json.loads((CONTRACTS / "event.schema.json").read_text(encoding="utf-8"))
VECTORS = json.loads((CONTRACTS / "fingerprint-vectors.json").read_text(encoding="utf-8"))
VALIDATOR = Draft7Validator(SCHEMA, format_checker=FormatChecker())


def event(**changes):
    base = {
        "schema_version": "1.0.0",
        "id": "c56a4180-65aa-42ec-a945-5fd21dec0538",
        "timestamp": "2026-12-08T14:30:00Z",
        "project_id": "9b1deb4d-3b7d-4bad-9bdd-2b0d7b3dcb6d",
        "category": "network",
        "event_type": "connection",
        "severity": "low",
        "source": {"collector": "test", "version": "1"},
        "network": {"protocol": "tcp", "src_ip": "192.0.2.1", "dst_ip": "2001:db8::1"},
    }
    return {**base, **changes}


def test_valid_event():
    assert VALIDATOR.is_valid(event())
    assert VALIDATOR.is_valid(event(timestamp="2026-12-08T14:30:00.123456+00:00"))
    assert VALIDATOR.is_valid(event(metadata={"a": "b", "n": 1, "ok": True, "z": None}))


@pytest.mark.parametrize(
    "changes",
    [
        {"timestamp": "yesterday"},
        {"timestamp": "2026-12-08T14:30:00"},
        {"timestamp": "2026-12-08T14:30:00+05:30"},
        {"timestamp": "2026-13-08T14:30:00Z"},
        {"network": {"protocol": "tcp", "src_ip": "nope", "dst_ip": "192.0.2.1"}},
        {"host": {"ip_addresses": ["999.1.1.1"]}},
        {"metadata": {str(i): i for i in range(33)}},
        {"metadata": {"a": "x" * 1025}},
        {"metadata": {"a": {"nested": 1}}},
    ],
)
def test_invalid_event(changes):
    assert not VALIDATOR.is_valid(event(**changes))


@pytest.mark.parametrize("vector", VECTORS["vectors"], ids=lambda v: v["name"])
def test_fingerprint_vector_is_self_consistent(vector):
    canonical = vector["canonical"].encode("utf-8")
    assert hashlib.sha256(canonical).hexdigest() == vector["fingerprint"]
    assert json.loads(vector["canonical"])[:3] == [
        "sentinel-fingerprint",
        1,
        vector["input"]["project_id"],
    ]
