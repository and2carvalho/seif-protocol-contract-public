"""Schema and semantic conformance checks for SEIF Composition v1."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import jsonschema

from tests.test_view_manifest import jcs

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "077-composition-v1"
PROTOCOL_ROOT = Path(os.environ.get("SEIF_PROTOCOL_DIR", str(ROOT.parent / "seif-protocol")))
COMPOSITION_SCHEMA = PROTOCOL_ROOT / "spec/core/schemas/seif.composition.v1.schema.json"
LIFECYCLE_SCHEMA = PROTOCOL_ROOT / "spec/core/schemas/seif.composition-lifecycle.v1.schema.json"
MANIFEST_PATH = ROOT / "corpus/protocol-conformance-manifest-v0.1.json"

TRANSITIONS = {
    "desired": None,
    "closure-resolved": "desired",
    "planned": "closure-resolved",
    "authorization-required": "planned",
    "materializing": "authorization-required",
    "verifying": "materializing",
    "observed": "verifying",
    "drifted": "observed",
    "rollback-required": "drifted",
    "rolling-back": "rollback-required",
    "rolled-back": "rolling-back",
}


def _loads(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(jcs(value).encode("utf-8")).hexdigest()


def _ref_key(ref: dict[str, Any]) -> tuple[bytes, bytes, bytes, bytes]:
    scope = ref["scope"]
    return tuple(part.encode("utf-8") for part in (scope["kind"], scope["id"], ref["kind"], ref["id"]))


def _pinned(ref: dict[str, Any]) -> bool:
    return ref.get("schema") == "seif.object-ref.v1" and bool(ref.get("version")) and bool(ref.get("digest"))


def _valid_composition(document: dict[str, Any]) -> bool:
    unsigned = {key: value for key, value in document.items() if key != "digest"}
    if document["digest"] != _digest(unsigned):
        return False
    lock = _loads(ROOT / "corpus/071-build-capability-profile/fixtures/composition-lock.json")
    if document["composition_lock"]["digest"] != _digest(lock):
        return False
    if document["project_ref"]["kind"] != "project" or not _pinned(document["project_ref"]):
        return False
    if document["build_profile_ref"] is not None and not _pinned(document["build_profile_ref"]):
        return False
    package = _loads(ROOT / "corpus/076-package-v1/valid/package.json")
    package_ref = document["members"][0]["package_ref"]
    if not _pinned(package_ref) or package_ref["kind"] != "package":
        return False
    if (package_ref["id"], package_ref["scope"], package_ref["version"], package_ref["digest"]) != (
        package["id"], package["scope"], package["version"], package["digest"]
    ):
        return False
    declared_points = {point["id"] for point in package["composition_points"]}
    if any(member["composition_point_id"] not in declared_points for member in document["members"]):
        return False
    order_keys = [
        (
            _ref_key(member["package_ref"]),
            member["composition_point_id"].encode("utf-8"),
            jcs(member["target_ref"]).encode("utf-8"),
        )
        for member in document["members"]
    ]
    binding_keys = [jcs(member) for member in document["members"]]
    return order_keys == sorted(order_keys) and len(binding_keys) == len(set(binding_keys))


def _valid_lifecycle(document: dict[str, Any]) -> bool:
    composition = _loads(CORPUS / "valid/composition.json")
    ref = document["composition_ref"]
    if not _pinned(ref) or ref["kind"] != "composition":
        return False
    if (ref["id"], ref["scope"], ref["version"], ref["digest"], document["composition_digest"]) != (
        composition["id"], composition["scope"], composition["version"], composition["digest"], composition["digest"]
    ):
        return False
    if document["previous_state"] != TRANSITIONS[document["state"]]:
        return False
    closure = document["dependency_closure"]
    closure_keys = [_ref_key(item) for item in closure]
    if closure_keys != sorted(closure_keys) or len(closure_keys) != len(set(closure_keys)):
        return False
    if document["state"] != "desired":
        package = _loads(ROOT / "corpus/076-package-v1/valid/package.json")
        expected = [*package["dependencies"], {
            "schema": "seif.object-ref.v1", "kind": "package", "id": package["id"], "scope": package["scope"],
            "version": package["version"], "digest": package["digest"]
        }]
        expected_keys = sorted(_ref_key(item) for item in expected)
        if closure_keys != expected_keys or not all(_pinned(item) for item in closure):
            return False
    if document["plan_ref"] is not None and document["plan_ref"].get("kind") != "composition-plan":
        return False
    if any(item.get("kind") != "operation" for item in document["operation_refs"]):
        return False
    if document["observation_ref"] is not None and document["observation_ref"].get("kind") != "observation":
        return False
    return document["rollback_target"] is None or (
        document["rollback_target"].get("kind") == "composition" and _pinned(document["rollback_target"])
    )


def _validators() -> tuple[jsonschema.Draft202012Validator, jsonschema.Draft202012Validator]:
    composition_schema = _loads(COMPOSITION_SCHEMA)
    lifecycle_schema = _loads(LIFECYCLE_SCHEMA)
    jsonschema.Draft202012Validator.check_schema(composition_schema)
    jsonschema.Draft202012Validator.check_schema(lifecycle_schema)
    return (
        jsonschema.Draft202012Validator(composition_schema, format_checker=jsonschema.FormatChecker()),
        jsonschema.Draft202012Validator(lifecycle_schema, format_checker=jsonschema.FormatChecker()),
    )


def test_positive_vectors() -> None:
    composition_validator, lifecycle_validator = _validators()
    index = _loads(CORPUS / "index.json")
    assert index["id"] == "077-composition-v1"
    for relative in index["valid"]:
        document = _loads(CORPUS / relative)
        is_manifest = document["schema"] == "seif.composition.v1"
        (composition_validator if is_manifest else lifecycle_validator).validate(document)
        assert (_valid_composition(document) if is_manifest else _valid_lifecycle(document)), relative


def test_negative_vectors_fail_schema_or_semantics() -> None:
    composition_validator, lifecycle_validator = _validators()
    index = _loads(CORPUS / "index.json")
    for relative in index["invalid"]:
        document = _loads(CORPUS / relative)
        is_manifest = document["schema"] == "seif.composition.v1"
        validator = composition_validator if is_manifest else lifecycle_validator
        schema_valid = not list(validator.iter_errors(document))
        assert not schema_valid or not (_valid_composition(document) if is_manifest else _valid_lifecycle(document)), relative


def test_corpus_manifest_binds_index_bytes() -> None:
    manifest = _loads(MANIFEST_PATH)
    matches = [entry for entry in manifest["entries"] if entry["id"] == "077-composition-v1"]
    assert len(matches) == 1
    entry = matches[0]
    assert entry["path"] == "corpus/077-composition-v1/index.json"
    assert entry["layer"] == "seif.composition.v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()
