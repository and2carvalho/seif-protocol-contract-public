"""Cross-language corpus consumer for pending ``links`` (SEIF-SCHEMA 0.3.0)."""

from __future__ import annotations

import hashlib
import json
import re
from datetime import date, datetime
from pathlib import Path
from typing import Any

from seif_protocol_contract.envelope_v1 import (
    SeifEnvelope,
    calculate_envelope_fingerprint,
    canonical_envelope_bytes,
    validate_envelope,
)

ROOT = Path(__file__).resolve().parents[1]
VECTOR_PATH = ROOT / "corpus" / "054-pending-links.json"
SCHEMA_PATH = (
    ROOT
    / "src/seif_protocol_contract/_vendor/seif_schema_bundle/types/pending.schema.json"
)


def _schema_errors(
    instance: Any, schema: dict[str, Any], path: str = "$"
) -> list[tuple[str, str]]:
    """Evaluate the JSON Schema keywords used by the vendored pending x-body."""
    errors: list[tuple[str, str]] = []

    expected_type = schema.get("type")
    type_ok = {
        "object": lambda v: isinstance(v, dict),
        "array": lambda v: isinstance(v, list),
        "string": lambda v: isinstance(v, str),
        "integer": lambda v: isinstance(v, int) and not isinstance(v, bool),
        "number": lambda v: isinstance(v, (int, float)) and not isinstance(v, bool),
        "boolean": lambda v: isinstance(v, bool),
        "null": lambda v: v is None,
    }
    if expected_type and not type_ok[expected_type](instance):
        return [("type", f"{path} must be {expected_type}")]

    if "enum" in schema and instance not in schema["enum"]:
        errors.append(("enum", f"{path} is outside enum"))
    if isinstance(instance, str):
        if len(instance) < schema.get("minLength", 0):
            errors.append(("minLength", f"{path} is too short"))
        if len(instance) > schema.get("maxLength", float("inf")):
            errors.append(("maxLength", f"{path} is too long"))
        if "pattern" in schema and re.search(schema["pattern"], instance) is None:
            errors.append(("pattern", f"{path} does not match pattern"))
        if schema.get("format") == "date":
            try:
                date.fromisoformat(instance)
            except ValueError:
                errors.append(("format", f"{path} is not a date"))
        elif schema.get("format") == "date-time":
            try:
                datetime.fromisoformat(instance.replace("Z", "+00:00"))
            except ValueError:
                errors.append(("format", f"{path} is not a date-time"))

    if isinstance(instance, dict):
        for key in schema.get("required", []):
            if key not in instance:
                errors.append(("required", f"{path}.{key} is required"))
        properties = schema.get("properties", {})
        for key, value in instance.items():
            if key in properties:
                errors.extend(_schema_errors(value, properties[key], f"{path}.{key}"))
            elif schema.get("additionalProperties") is False:
                errors.append(("additionalProperties", f"{path}.{key} is not allowed"))

    if isinstance(instance, list) and "items" in schema:
        for index, value in enumerate(instance):
            errors.extend(_schema_errors(value, schema["items"], f"{path}[{index}]"))

    for branch in schema.get("allOf", []):
        errors.extend(_schema_errors(instance, branch, path))
    condition = schema.get("if")
    if condition is not None:
        if not _schema_errors(instance, condition, path):
            errors.extend(_schema_errors(instance, schema.get("then", {}), path))
    return errors


def _body_errors(body: dict[str, Any], pending_schema: dict[str, Any]):
    return _schema_errors(body, pending_schema["x-body"])


def test_054_pending_links_corpus_accept_reject_and_canonical_parity() -> None:
    vector = json.loads(VECTOR_PATH.read_text(encoding="utf-8"))
    pending_schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    bundle_manifest = json.loads(
        (SCHEMA_PATH.parents[1] / "bundle-manifest.json").read_text(encoding="utf-8")
    )

    assert vector["name"] == "054-pending-links"
    # The vector pins the schema version that introduced links; any later
    # additive bundle must still satisfy it.
    assert vector["schema_version"] == "0.3.0"
    assert tuple(map(int, bundle_manifest["version"].split("."))) >= (0, 3, 0)
    assert [case["id"] for case in vector["valid"]] == [
        "depends_on",
        "supersedes",
        "fulfills",
        "legacy_without_links",
    ]
    assert [case["id"] for case in vector["invalid"]] == [
        "invalid_relation",
        "malformed_target",
        "incomplete_source",
        "missing_review_fields",
        "sha256_trailing_newline",
    ]

    for case in vector["valid"]:
        errors = _body_errors(case["body"], pending_schema)
        assert not errors, f"{case['id']} unexpectedly rejected by vendored schema: {errors}"
        env = SeifEnvelope(frontmatter=dict(case["frontmatter"]), body=case["body"])
        validate_envelope(env)
        canonical = canonical_envelope_bytes(env.frontmatter, env.body, for_hash=True)
        assert canonical == case["expected"]["canonical_bytes_utf8"].encode("utf-8")
        assert calculate_envelope_fingerprint(env.frontmatter, env.body) == case[
            "expected"
        ]["sha256"]

    for case in vector["invalid"]:
        errors = _body_errors(case["body"], pending_schema)
        expected = case["expected_rejection"]
        expected_keyword = expected["keyword"]
        assert any(keyword == expected_keyword for keyword, _ in errors), (
            f"{case['id']} expected schema keyword {expected_keyword!r}, got {errors}"
        )
        reasons = {
            "enum": "links[].rel must be one of depends_on, supersedes, fulfills",
            "required": "schema-required field is missing",
            "maxLength": "source.sha256 must be exactly 64 hexadecimal characters",
        }
        assert expected["reason"] == reasons[expected_keyword]


def test_053_pending_lifecycle_vector_remains_present() -> None:
    """Keep the preceding lifecycle vector in the same conformance gate."""
    vector = json.loads(
        (ROOT / "corpus/053-pending-lifecycle-signature.json").read_text(
            encoding="utf-8"
        )
    )
    assert vector["name"] == "053-pending-lifecycle-signature"


def test_054_is_hash_pinned_in_protocol_manifest() -> None:
    manifest = json.loads(
        (ROOT / "corpus/protocol-conformance-manifest-v0.1.json").read_text(
            encoding="utf-8"
        )
    )
    matches = [
        entry for entry in manifest["entries"] if entry["id"] == "054-pending-links"
    ]
    assert manifest["entry_count"] == len(manifest["entries"])
    assert len(matches) == 1, "054 must be listed exactly once, never skipped"
    entry = matches[0]
    assert entry["path"] == "corpus/054-pending-links.json"
    assert entry["layer"] == "SEIF-PENDING-v1/links"
    assert entry["sha256"] == hashlib.sha256(VECTOR_PATH.read_bytes()).hexdigest()
