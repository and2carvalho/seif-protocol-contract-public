"""Schema and semantic conformance checks for SEIF Operation v1."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import jsonschema
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "075-operation-v1"
PROTOCOL_ROOT = Path(
    os.environ.get("SEIF_PROTOCOL_DIR", str(ROOT.parent / "seif-protocol"))
)
REF_SCHEMA_PATH = PROTOCOL_ROOT / "spec" / "core" / "schemas" / "seif.object-ref.v1.schema.json"
OPERATION_SCHEMA_PATH = PROTOCOL_ROOT / "spec" / "core" / "schemas" / "seif.operation.v1.schema.json"
MANIFEST_PATH = ROOT / "corpus" / "protocol-conformance-manifest-v0.1.json"


def _loads(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _all_null(value: dict[str, Any], keys: tuple[str, ...]) -> bool:
    return all(value.get(key) is None for key in keys)


def _semantically_valid(document: dict[str, Any]) -> bool:
    request = document["request"]
    decision = document["decision"]
    effect = document["effect"]
    receipt = document["receipt"]
    if decision["request_id"] != request["request_id"]:
        return False

    if decision["outcome"] == "pending":
        return (
            decision["decision_id"] is None
            and decision["decided_at"] is None
            and effect["decision_id"] is None
            and effect["state"] == "not-started"
            and _all_null(effect, ("effect_id", "observed_at", "result_digest"))
            and receipt["state"] == "NOT_STARTED"
            and _all_null(receipt, ("effect_id", "receipt_id", "consumer", "confirmed_at"))
        )

    if not decision["decision_id"] or not decision["decided_at"]:
        return False
    if effect["decision_id"] != decision["decision_id"]:
        return False

    if decision["outcome"] == "denied":
        return (
            effect["state"] == "not-started"
            and _all_null(effect, ("effect_id", "observed_at", "result_digest"))
            and receipt["state"] == "NOT_REQUIRED"
            and _all_null(receipt, ("effect_id", "receipt_id", "consumer", "confirmed_at"))
        )

    if effect["state"] == "applied":
        if not effect["effect_id"] or not effect["observed_at"]:
            return False
        if receipt["effect_id"] != effect["effect_id"]:
            return False
    elif effect["state"] == "not-applied":
        if not effect["effect_id"] or not effect["observed_at"]:
            return False
        if receipt["state"] != "NOT_REQUIRED" or not _all_null(receipt, ("receipt_id", "consumer", "confirmed_at")):
            return False
    elif effect["state"] == "not-started":
        if not _all_null(effect, ("effect_id", "observed_at", "result_digest")):
            return False
        if receipt["state"] != "NOT_STARTED" or not _all_null(receipt, ("effect_id", "receipt_id", "consumer", "confirmed_at")):
            return False

    if receipt["state"] == "CONSUMER_CONFIRMED":
        return (
            effect["state"] == "applied"
            and bool(receipt["receipt_id"])
            and receipt["consumer"] is not None
            and bool(receipt["confirmed_at"])
        )
    if receipt["state"] == "PENDING":
        return effect["state"] == "applied" and _all_null(receipt, ("receipt_id", "consumer", "confirmed_at"))
    if receipt["state"] == "FAILED":
        return effect["state"] == "applied" and bool(receipt["receipt_id"])
    return receipt["state"] in {"NOT_STARTED", "NOT_REQUIRED"}


def _validator() -> jsonschema.Draft202012Validator:
    ref_schema = _loads(REF_SCHEMA_PATH)
    operation_schema = _loads(OPERATION_SCHEMA_PATH)
    jsonschema.Draft202012Validator.check_schema(ref_schema)
    jsonschema.Draft202012Validator.check_schema(operation_schema)
    registry = Registry().with_resource(ref_schema["$id"], Resource.from_contents(ref_schema))
    return jsonschema.Draft202012Validator(
        operation_schema,
        registry=registry,
        format_checker=jsonschema.FormatChecker(),
    )


def test_positive_vectors() -> None:
    validator = _validator()
    index = _loads(CORPUS / "index.json")
    assert index["id"] == "075-operation-v1"
    for relative in index["valid"]:
        document = _loads(CORPUS / relative)
        validator.validate(document)
        assert _semantically_valid(document), relative


def test_negative_vectors_fail_schema_or_semantics() -> None:
    validator = _validator()
    index = _loads(CORPUS / "index.json")
    for relative in index["invalid"]:
        document = _loads(CORPUS / relative)
        schema_valid = not list(validator.iter_errors(document))
        assert not schema_valid or not _semantically_valid(document), relative


def test_corpus_manifest_binds_index_bytes() -> None:
    manifest = _loads(MANIFEST_PATH)
    assert manifest["entry_count"] == len(manifest["entries"])
    matches = [entry for entry in manifest["entries"] if entry["id"] == "075-operation-v1"]
    assert len(matches) == 1
    entry = matches[0]
    assert entry["path"] == "corpus/075-operation-v1/index.json"
    assert entry["layer"] == "seif.operation.v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()
