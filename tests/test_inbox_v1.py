"""Contract tests: SEIF-INBOX-MESSAGE-v1 schema and cross-language vectors (§12, REQ-26)."""

from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path

import pytest

_ROOT = Path(__file__).resolve().parents[1]
_MESSAGE_V1 = _ROOT / "docs" / "schemas" / "SEIF-INBOX-MESSAGE-v1.json"
_VECTORS_V1 = _ROOT / "tests" / "fixtures" / "inbox-watermark-vectors-v1.json"


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def test_message_v1_schema_identity_and_spec_refs(spec_text: str) -> None:
    schema = _load(_MESSAGE_V1)
    assert schema["$id"].endswith("SEIF-INBOX-MESSAGE-v1.json")
    assert schema["title"] == "SEIF inbox message body v1"
    assert schema["additionalProperties"] is False
    assert set(schema["required"]) == {
        "channel", "priority", "envelope_seif", "watermark_hash", "sent_at",
    }
    assert "docs/schemas/SEIF-INBOX-MESSAGE-v1.json" in spec_text
    assert "docs/schemas/SEIF-INBOX-MESSAGE-v0.5.json" in spec_text
    assert "tests/fixtures/inbox-watermark-vectors-v1.json" in spec_text
    assert "watermark_mismatch" in spec_text
    assert "legacy_fs_key" in spec_text


def test_watermark_vectors_v1_match_decoded_bytes_formula() -> None:
    fixture = _load(_VECTORS_V1)
    vectors = fixture["vectors"]
    assert len(vectors) >= 3
    names = {v["name"] for v in vectors}
    assert {"padded_base64", "no_padding_needed_multiple_of_3", "non_ascii_bytes"}.issubset(names)

    for v in vectors:
        raw = base64.b64decode(v["envelope_seif"], validate=True)
        got = hashlib.sha256(
            v["sender_identity"].encode("utf-8") + raw + v["sent_at"].encode("utf-8")
        ).hexdigest()
        assert got == v["watermark_hash"], f"vector {v['name']} mismatch"
        assert len(got) == 64 and got == got.lower()


@pytest.mark.parametrize("sent_at", [
    "2026-12-29T02:10:00Z",          # missing milliseconds
    "2026-12-29T02:10:00.000+00:00", # offset instead of Z
    "2026-12-29T02:10:00.12Z",       # 2 fractional digits instead of 3
    "2026-12-29T02:10:00.123456Z",   # microseconds instead of milliseconds
    "2026-12-29 02:10:00.000Z",      # space instead of T
])
def test_message_v1_rejects_non_canonical_sent_at(sent_at: str) -> None:
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.validators.Draft202012Validator(_load(_MESSAGE_V1))
    body = {
        "channel": "handoff",
        "priority": "medium",
        "envelope_seif": "aGVsbG8=",
        "watermark_hash": "61a74a22a2440ed203defd1ce4b9be8bd5b8e5c6c86b306d025fa33dd921593b",
        "sent_at": sent_at,
    }
    errors = list(validator.iter_errors(body))
    assert errors, f"expected rejection for non-canonical sent_at {sent_at!r}"


def test_message_v1_accepts_all_vectors() -> None:
    jsonschema = pytest.importorskip("jsonschema")
    validator = jsonschema.validators.Draft202012Validator(_load(_MESSAGE_V1))
    for v in _load(_VECTORS_V1)["vectors"]:
        body = {
            "channel": "handoff",
            "priority": "high",
            "envelope_seif": v["envelope_seif"],
            "watermark_hash": v["watermark_hash"],
            "sent_at": v["sent_at"],
        }
        validator.validate(body)
