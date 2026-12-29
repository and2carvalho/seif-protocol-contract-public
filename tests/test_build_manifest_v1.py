"""Schema, semantic, and reproducibility checks for SEIF Build Manifest v1."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import jsonschema

from tests.test_view_manifest import jcs

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "079-build-manifest-v1"
PROTOCOL_ROOT = Path(os.environ.get("SEIF_PROTOCOL_DIR", str(ROOT.parent / "seif-protocol")))
BUILD_MANIFEST_SCHEMA = PROTOCOL_ROOT / "spec/core/schemas/seif.build-manifest.v1.schema.json"
MANIFEST_PATH = ROOT / "corpus/protocol-conformance-manifest-v0.1.json"


def _loads(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(jcs(value).encode("utf-8")).hexdigest()


def _ref_key(ref: dict[str, Any]) -> tuple[bytes, bytes, bytes, bytes]:
    scope = ref["scope"]
    return tuple(part.encode("utf-8") for part in (scope["kind"], scope["id"], ref["kind"], ref["id"]))


def _pinned(ref: dict[str, Any]) -> bool:
    return ref.get("schema") == "seif.object-ref.v1" and bool(ref.get("version")) and bool(ref.get("digest"))


def _valid_build_manifest(document: dict[str, Any]) -> bool:
    unsigned = {key: value for key, value in document.items() if key != "digest"}
    if document["digest"] != _digest(unsigned):
        return False
    lock = _loads(ROOT / "corpus/071-build-capability-profile/fixtures/composition-lock.json")
    if document["composition_lock"]["digest"] != _digest(lock):
        return False
    composition = _loads(ROOT / "corpus/077-composition-v1/valid/composition.json")
    if document["project_ref"]["kind"] != "project" or not _pinned(document["project_ref"]):
        return False
    comp_ref = document["composition_ref"]
    if comp_ref["kind"] != "composition" or not _pinned(comp_ref):
        return False
    if (comp_ref["id"], comp_ref["scope"], comp_ref["version"], comp_ref["digest"]) != (
        composition["id"],
        composition["scope"],
        composition["version"],
        composition["digest"],
    ):
        return False
    if not _pinned(document["runtime_ref"]):
        return False
    if document["sdk_ref"] is not None and not _pinned(document["sdk_ref"]):
        return False
    closure = document["dependency_closure"]
    if not closure or not all(item.get("kind") == "package" and _pinned(item) for item in closure):
        return False
    closure_keys = [_ref_key(item) for item in closure]
    if closure_keys != sorted(closure_keys) or len(closure_keys) != len(set(closure_keys)):
        return False
    package = _loads(ROOT / "corpus/076-package-v1/valid/package.json")
    expected_closure = [
        *package["dependencies"],
        {
            "schema": "seif.object-ref.v1",
            "kind": "package",
            "id": package["id"],
            "scope": package["scope"],
            "version": package["version"],
            "digest": package["digest"],
        },
    ]
    if closure_keys != sorted(_ref_key(item) for item in expected_closure):
        return False
    caps = document["capabilities_requested"]
    cap_keys = [_ref_key(item) for item in caps]
    return cap_keys == sorted(cap_keys) and len(cap_keys) == len(set(cap_keys))


def _validator() -> jsonschema.Draft202012Validator:
    schema = _loads(BUILD_MANIFEST_SCHEMA)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())


def test_positive_vectors() -> None:
    validator = _validator()
    index = _loads(CORPUS / "index.json")
    assert index["id"] == "079-build-manifest-v1"
    for relative in index["valid"]:
        document = _loads(CORPUS / relative)
        validator.validate(document)
        assert _valid_build_manifest(document), relative


def test_reproducible_manifest_digests_match() -> None:
    first_bytes = (CORPUS / "valid/build-manifest.json").read_bytes()
    second_bytes = (CORPUS / "valid/build-manifest-reproducible-key-order.json").read_bytes()
    assert first_bytes != second_bytes
    first = json.loads(first_bytes.decode("utf-8"))
    second = json.loads(second_bytes.decode("utf-8"))
    assert first["digest"] == second["digest"]
    assert first["effective_config_digest"] == second["effective_config_digest"]
    assert _digest({"a": 1, "b": 2}) == _digest({"b": 2, "a": 1})
    assert first["effective_config_digest"] == _digest({"a": 1, "b": 2})


def test_negative_vectors_fail_schema_or_semantics() -> None:
    validator = _validator()
    index = _loads(CORPUS / "index.json")
    for relative in index["invalid"]:
        document = _loads(CORPUS / relative)
        schema_valid = not list(validator.iter_errors(document))
        assert not schema_valid or not _valid_build_manifest(document), relative


def test_normative_corpus_excluded_from_baseline_manifest() -> None:
    index = _loads(CORPUS / "index.json")
    assert index["status"] == "normative"
    assert index["decision_id"] == "decision-2026-12-25-build-manifest-v1-promotion"
    assert index["outside_conformance_baseline"] is True
    manifest = _loads(MANIFEST_PATH)
    assert manifest["entry_count"] == len(manifest["entries"])
    matches = [entry for entry in manifest["entries"] if entry["id"] == "079-build-manifest-v1"]
    assert matches == [], "079-build-manifest-v1 remains outside the Protocol v0.1 baseline manifest"
