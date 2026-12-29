"""Schema and semantic conformance checks for SEIF Object Reference v1."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "072-object-ref-v1"
PROTOCOL_ROOT = Path(
    os.environ.get("SEIF_PROTOCOL_DIR", str(ROOT.parent / "seif-protocol"))
)
SCHEMA_PATH = PROTOCOL_ROOT / "spec" / "core" / "schemas" / "seif.object-ref.v1.schema.json"
MANIFEST_PATH = ROOT / "corpus" / "protocol-conformance-manifest-v0.1.json"


def _loads(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _semantically_valid(document: dict[str, Any]) -> bool:
    reference = document.get("ref", document)
    if reference.get("schema") == "seif.object-ref.v1":
        for value in (reference["id"], reference["scope"]["id"]):
            if value.startswith("/") or re.match(r"^[A-Za-z]:[\\/]", value) or value.startswith("\\\\"):
                return False
    if document.get("schema") != "seif.object-resolution.v1" or document.get("status") != "known":
        return True
    ref = document["ref"]
    resolved = document["resolved"]
    for pin in ("version", "digest"):
        if pin in ref and resolved.get(pin) != ref[pin]:
            return False
    return True


def test_schema_and_positive_vectors() -> None:
    schema = _loads(SCHEMA_PATH)
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    index = _loads(CORPUS / "index.json")
    assert index["id"] == "072-object-ref-v1"
    for relative in index["valid"]:
        document = _loads(CORPUS / relative)
        validator.validate(document)
        assert _semantically_valid(document), relative


def test_negative_vectors_fail_schema_or_semantics() -> None:
    schema = _loads(SCHEMA_PATH)
    validator = jsonschema.Draft202012Validator(schema)
    index = _loads(CORPUS / "index.json")
    for relative in index["invalid"]:
        document = _loads(CORPUS / relative)
        schema_valid = not list(validator.iter_errors(document))
        assert not schema_valid or not _semantically_valid(document), relative


def test_corpus_manifest_binds_index_bytes() -> None:
    manifest = _loads(MANIFEST_PATH)
    matches = [entry for entry in manifest["entries"] if entry["id"] == "072-object-ref-v1"]
    assert len(matches) == 1
    entry = matches[0]
    assert entry["path"] == "corpus/072-object-ref-v1/index.json"
    assert entry["layer"] == "seif.object-ref.v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()
