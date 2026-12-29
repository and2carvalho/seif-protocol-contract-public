"""Contract tests: SEIF inbox v0.5 schemas (protocol-spec-v0.md §12).

Validates SEIF-INBOX-MESSAGE-v0.5 and SEIF-INBOX-RECEPTOR-CONFIG-v0.5
against representative positive and negative payloads. These run
without a server — they validate schema files against in-test fixtures.
"""

from __future__ import annotations

import json
from pathlib import Path

import pytest

_SCHEMAS = Path(__file__).resolve().parents[1] / "docs" / "schemas"
_MESSAGE_SCHEMA_FILE = _SCHEMAS / "SEIF-INBOX-MESSAGE-v0.5.json"
_RECEPTOR_SCHEMA_FILE = _SCHEMAS / "SEIF-INBOX-RECEPTOR-CONFIG-v0.5.json"

# Reusable 64-hex sample (sha256 of the empty string).
_SHA256_EMPTY = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


# ── existence + identity ──────────────────────────────────────────────────


def test_message_schema_file_exists_and_advertises_id():
    schema = _load(_MESSAGE_SCHEMA_FILE)
    assert schema["$id"].endswith("SEIF-INBOX-MESSAGE-v0.5.json")
    assert schema["title"] == "SEIF inbox message body v0.5"
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    required = set(schema["required"])
    assert required == {
        "channel", "priority", "envelope_seif", "watermark_hash", "sent_at",
    }


def test_receptor_schema_file_exists_and_advertises_id():
    schema = _load(_RECEPTOR_SCHEMA_FILE)
    assert schema["$id"].endswith("SEIF-INBOX-RECEPTOR-CONFIG-v0.5.json")
    assert schema["title"] == "SEIF inbox receptor config v0.5"
    assert schema["type"] == "object"
    assert schema["additionalProperties"] is False
    assert schema["required"] == ["enable"]
    # Retention bounds matche the engine-side 1-90 CHECK constraint.
    rd = schema["properties"]["retention_days"]
    assert rd["minimum"] == 1
    assert rd["maximum"] == 90
    assert rd["default"] == 7


# ── §12 spec cross-references ────────────────────────────────────────────


def test_spec_references_inbox_schemas(spec_text: str) -> None:
    """§12.8 must point at both schema files; without this the spec is
    out of sync with the docs/schemas/ tree."""
    assert "docs/schemas/SEIF-INBOX-MESSAGE-v0.5.json" in spec_text
    assert "docs/schemas/SEIF-INBOX-RECEPTOR-CONFIG-v0.5.json" in spec_text


def test_spec_has_inbox_section(spec_text: str) -> None:
    """Inbox section is the s263 v0.5 deliverable; §10 tbd-11 RESOLVED."""
    assert "## 12. Inbox" in spec_text
    assert "/v1/inbox/<workspace_id>" in spec_text
    assert "RESOLVED 2026-05-27 (s263, v0.5)" in spec_text
    # Path A consolidation marker on the SYNC-MANIFEST side-doc.
    assert "consolidated into spec body s263" in spec_text


# ── SEIF-INBOX-MESSAGE-v0.5 positive cases ───────────────────────────────


def _minimal_message() -> dict:
    return {
        "channel": "handoff",
        "priority": "medium",
        "envelope_seif": "ZW52ZWxvcGVfYnl0ZXM=",  # base64("envelope_bytes")
        "watermark_hash": _SHA256_EMPTY,
        "sent_at": "2026-05-27T12:00:00Z",
    }


def test_message_accepts_minimal_required_payload():
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_MESSAGE_SCHEMA_FILE)
    jsonschema.validators.Draft202012Validator(schema).validate(_minimal_message())


def test_message_accepts_custom_channel_and_expires_at():
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_MESSAGE_SCHEMA_FILE)
    body = _minimal_message()
    body["channel"] = "custom:c273-handoff"
    body["priority"] = "high"
    body["expires_at"] = "2026-06-03T12:00:00Z"
    jsonschema.validators.Draft202012Validator(schema).validate(body)


@pytest.mark.parametrize("channel", [
    "cycle", "seed", "decision", "handoff", "control",
    "custom:default", "custom:a", "custom:c273.wave11b-z",
])
def test_message_accepts_reserved_and_custom_channels(channel):
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_MESSAGE_SCHEMA_FILE)
    body = _minimal_message()
    body["channel"] = channel
    jsonschema.validators.Draft202012Validator(schema).validate(body)


# ── SEIF-INBOX-MESSAGE-v0.5 negative cases ───────────────────────────────


@pytest.mark.parametrize("mutator,reason", [
    (lambda b: b.pop("channel"), "missing required channel"),
    (lambda b: b.pop("watermark_hash"), "missing required watermark_hash"),
    (lambda b: b.pop("envelope_seif"), "missing required envelope_seif"),
    (lambda b: b.pop("sent_at"), "missing required sent_at"),
    (lambda b: b.update(channel="unknown-channel"), "channel outside reserved+custom"),
    (lambda b: b.update(channel="custom:Bad CAPS"), "custom channel suffix has CAPS+space"),
    (lambda b: b.update(priority="urgent"), "priority outside enum"),
    (lambda b: b.update(watermark_hash="SHORT"), "watermark_hash not 64 hex"),
    (lambda b: b.update(watermark_hash="A" * 64), "watermark_hash uppercase rejected"),
    (lambda b: b.update(envelope_seif=""), "envelope_seif empty"),
    (lambda b: b.update(extra_field="leak"), "additionalProperties forbidden"),
])
def test_message_rejects_invalid_payloads(mutator, reason):
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_MESSAGE_SCHEMA_FILE)
    validator = jsonschema.validators.Draft202012Validator(schema)
    body = _minimal_message()
    mutator(body)
    errors = list(validator.iter_errors(body))
    assert errors, f"expected rejection ({reason}), got pass for {body!r}"


# ── SEIF-INBOX-RECEPTOR-CONFIG-v0.5 positive cases ───────────────────────


def test_receptor_accepts_minimal_enable_only():
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_RECEPTOR_SCHEMA_FILE)
    jsonschema.validators.Draft202012Validator(schema).validate({"enable": True})


def test_receptor_accepts_default_retention_and_wildcard_allowlist():
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_RECEPTOR_SCHEMA_FILE)
    body = {"enable": True, "retention_days": 7, "accept_from": ["*"]}
    jsonschema.validators.Draft202012Validator(schema).validate(body)


@pytest.mark.parametrize("retention", [1, 7, 30, 89, 90])
def test_receptor_accepts_retention_within_1_to_90(retention):
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_RECEPTOR_SCHEMA_FILE)
    body = {"enable": True, "retention_days": retention}
    jsonschema.validators.Draft202012Validator(schema).validate(body)


def test_receptor_accepts_workspace_id_allowlist():
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_RECEPTOR_SCHEMA_FILE)
    body = {
        "enable": True,
        "accept_from": ["ws_abc123", "ws_def456"],
    }
    jsonschema.validators.Draft202012Validator(schema).validate(body)


def test_receptor_accepts_empty_allowlist():
    """Empty allowlist is valid syntax — semantics (rejects everything
    except owner-grade) live in spec §12.3, not in the schema."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_RECEPTOR_SCHEMA_FILE)
    body = {"enable": True, "accept_from": []}
    jsonschema.validators.Draft202012Validator(schema).validate(body)


# ── SEIF-INBOX-RECEPTOR-CONFIG-v0.5 negative cases ───────────────────────


@pytest.mark.parametrize("body,reason", [
    ({}, "missing required enable"),
    ({"enable": True, "retention_days": 0}, "retention below 1"),
    ({"enable": True, "retention_days": 91}, "retention above 90"),
    ({"enable": True, "retention_days": -1}, "negative retention"),
    ({"enable": "yes"}, "enable must be boolean"),
    ({"enable": True, "accept_from": [""]}, "allowlist entry empty"),
    ({"enable": True, "accept_from": ["valid", 42]}, "allowlist entry non-string"),
    ({"enable": True, "extra_field": "leak"}, "additionalProperties forbidden"),
])
def test_receptor_rejects_invalid_payloads(body, reason):
    jsonschema = pytest.importorskip("jsonschema")
    schema = _load(_RECEPTOR_SCHEMA_FILE)
    errors = list(
        jsonschema.validators.Draft202012Validator(schema).iter_errors(body)
    )
    assert errors, f"expected rejection ({reason}), got pass for {body!r}"
