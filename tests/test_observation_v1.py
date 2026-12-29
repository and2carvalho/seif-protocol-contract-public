"""Schema and semantic conformance checks for SEIF Observation v1."""

from __future__ import annotations

import hashlib
import json
import os
import re
from datetime import datetime
from pathlib import Path
from typing import Any

import jsonschema
from referencing import Registry, Resource

from tests.test_view_manifest import jcs

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "073-observation-v1"
PROTOCOL_ROOT = Path(
    os.environ.get("SEIF_PROTOCOL_DIR", str(ROOT.parent / "seif-protocol"))
)
REF_SCHEMA_PATH = PROTOCOL_ROOT / "spec" / "core" / "schemas" / "seif.object-ref.v1.schema.json"
OBSERVATION_SCHEMA_PATH = PROTOCOL_ROOT / "spec" / "core" / "schemas" / "seif.observation.v1.schema.json"
MANIFEST_PATH = ROOT / "corpus" / "protocol-conformance-manifest-v0.1.json"


def _loads(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _time(value: str) -> datetime:
    assert value.endswith("Z"), value
    return datetime.fromisoformat(value[:-1] + "+00:00")


def _is_absolute_host_path(value: str) -> bool:
    return value.startswith("/") or bool(re.match(r"^[A-Za-z]:[\\/]", value)) or value.startswith("\\\\")


def _semantically_valid(document: dict[str, Any]) -> bool:
    for reference in (document["source"], document["target"]):
        if _is_absolute_host_path(reference["id"]) or _is_absolute_host_path(reference["scope"]["id"]):
            return False

    knowledge = document["knowledge"]
    if "value_digest" in document:
        canonical = jcs(document["value"]).encode("utf-8")
        expected = "sha256:" + hashlib.sha256(canonical).hexdigest()
        if document["value_digest"] != expected:
            return False

    if knowledge in {"effective", "observed"}:
        freshness = document["freshness"]
        if freshness["state"] == "fresh" and _time(freshness["valid_until"]) <= _time(document["recorded_at"]):
            return False
        if freshness["state"] == "stale" and _time(freshness["valid_until"]) > _time(document["recorded_at"]):
            return False
    return True


def _validator() -> jsonschema.Draft202012Validator:
    ref_schema = _loads(REF_SCHEMA_PATH)
    observation_schema = _loads(OBSERVATION_SCHEMA_PATH)
    jsonschema.Draft202012Validator.check_schema(ref_schema)
    jsonschema.Draft202012Validator.check_schema(observation_schema)
    registry = Registry().with_resource(ref_schema["$id"], Resource.from_contents(ref_schema))
    return jsonschema.Draft202012Validator(observation_schema, registry=registry)


def test_positive_vectors() -> None:
    validator = _validator()
    index = _loads(CORPUS / "index.json")
    assert index["id"] == "073-observation-v1"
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
    matches = [entry for entry in manifest["entries"] if entry["id"] == "073-observation-v1"]
    assert len(matches) == 1
    entry = matches[0]
    assert entry["path"] == "corpus/073-observation-v1/index.json"
    assert entry["layer"] == "seif.observation.v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()
