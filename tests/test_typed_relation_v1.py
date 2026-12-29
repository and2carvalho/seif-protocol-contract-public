"""Schema and semantic conformance checks for SEIF Typed Relation v1."""

from __future__ import annotations

import json
import os
import re
from pathlib import Path
from typing import Any

import jsonschema
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "074-typed-relation-v1"
PROTOCOL_ROOT = Path(
    os.environ.get("SEIF_PROTOCOL_DIR", str(ROOT.parent / "seif-protocol"))
)
REF_SCHEMA_PATH = PROTOCOL_ROOT / "spec" / "core" / "schemas" / "seif.object-ref.v1.schema.json"
RELATION_SCHEMA_PATH = PROTOCOL_ROOT / "spec" / "core" / "schemas" / "seif.typed-relation.v1.schema.json"
MANIFEST_PATH = ROOT / "corpus" / "protocol-conformance-manifest-v0.1.json"


def _loads(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _is_absolute_host_path(value: str) -> bool:
    return value.startswith("/") or bool(re.match(r"^[A-Za-z]:[\\/]", value)) or value.startswith("\\\\")


def _semantically_valid(document: dict[str, Any]) -> bool:
    for endpoint in (document["source"], document["target"], document["scope"]):
        if _is_absolute_host_path(endpoint["id"]) or _is_absolute_host_path(endpoint["scope"]["id"]):
            return False
    return True


def _validator() -> jsonschema.Draft202012Validator:
    ref_schema = _loads(REF_SCHEMA_PATH)
    relation_schema = _loads(RELATION_SCHEMA_PATH)
    jsonschema.Draft202012Validator.check_schema(ref_schema)
    jsonschema.Draft202012Validator.check_schema(relation_schema)
    registry = Registry().with_resource(ref_schema["$id"], Resource.from_contents(ref_schema))
    return jsonschema.Draft202012Validator(relation_schema, registry=registry)


def test_positive_vectors() -> None:
    validator = _validator()
    index = _loads(CORPUS / "index.json")
    assert index["id"] == "074-typed-relation-v1"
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
    import hashlib

    manifest = _loads(MANIFEST_PATH)
    matches = [entry for entry in manifest["entries"] if entry["id"] == "074-typed-relation-v1"]
    assert len(matches) == 1
    entry = matches[0]
    assert entry["path"] == "corpus/074-typed-relation-v1/index.json"
    assert entry["layer"] == "seif.typed-relation.v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()
