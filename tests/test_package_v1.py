"""Schema and semantic conformance checks for SEIF Package v1."""

from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
from typing import Any

import jsonschema

from tests.test_view_manifest import jcs

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "076-package-v1"
PROTOCOL_ROOT = Path(os.environ.get("SEIF_PROTOCOL_DIR", str(ROOT.parent / "seif-protocol")))
PACKAGE_SCHEMA = PROTOCOL_ROOT / "spec/core/schemas/seif.package.v1.schema.json"
LIFECYCLE_SCHEMA = PROTOCOL_ROOT / "spec/core/schemas/seif.package-lifecycle.v1.schema.json"
MANIFEST_PATH = ROOT / "corpus/protocol-conformance-manifest-v0.1.json"


def _loads(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(jcs(value).encode("utf-8")).hexdigest()


def _ref_key(ref: dict[str, Any]) -> tuple[bytes, bytes, bytes, bytes]:
    scope = ref["scope"]
    return tuple(part.encode("utf-8") for part in (scope["kind"], scope["id"], ref["kind"], ref["id"]))


def _semantically_valid(document: dict[str, Any], index: dict[str, Any]) -> bool:
    if document.get("schema") == "seif.package.v1":
        unsigned = {key: value for key, value in document.items() if key != "digest"}
        if document["digest"] != _digest(unsigned):
            return False
        arrays = (
            ("dependencies", _ref_key),
            ("requirements", _ref_key),
            ("capabilities_requested", _ref_key),
            ("content", lambda entry: _ref_key(entry["ref"])),
            ("composition_points", lambda entry: entry["id"].encode("utf-8")),
        )
        for name, key in arrays:
            values = [key(entry) for entry in document[name]]
            if values != sorted(values) or len(values) != len(set(values)):
                return False
        provides = document.get("provides", [])
        if provides != sorted(provides, key=lambda value: value.encode("utf-8")):
            return False
        if len(provides) != len(set(provides)) or document["id"] in provides:
            return False
        fixture_paths = [CORPUS / relative for relative in index["fixtures"]]
        content_bytes = {hashlib.sha256(path.read_bytes()).hexdigest() for path in fixture_paths}
        return all(entry["digest"].removeprefix("sha256:") in content_bytes for entry in document["content"])

    if document.get("schema") == "seif.package-lifecycle.v1":
        package_ref = document["package_ref"]
        package = _loads(CORPUS / "valid/package.json")
        return (
            package_ref.get("kind") == "package"
            and package_ref.get("schema") == "seif.object-ref.v1"
            and package_ref.get("id") == package["id"]
            and package_ref.get("scope") == package["scope"]
            and package_ref.get("version") == package["version"]
            and package_ref.get("digest") == document["package_digest"]
            and document["package_digest"] == package["digest"]
            and (document["state"] == "activated") == (document["activation_decision"] is not None)
            and (document["state"] == "activated") == (document["composition_ref"] is not None)
        )
    return False


def _validators() -> tuple[jsonschema.Draft202012Validator, jsonschema.Draft202012Validator]:
    package_schema = _loads(PACKAGE_SCHEMA)
    lifecycle_schema = _loads(LIFECYCLE_SCHEMA)
    jsonschema.Draft202012Validator.check_schema(package_schema)
    jsonschema.Draft202012Validator.check_schema(lifecycle_schema)
    return (
        jsonschema.Draft202012Validator(package_schema, format_checker=jsonschema.FormatChecker()),
        jsonschema.Draft202012Validator(lifecycle_schema, format_checker=jsonschema.FormatChecker()),
    )


def test_positive_vectors() -> None:
    package_validator, lifecycle_validator = _validators()
    index = _loads(CORPUS / "index.json")
    assert index["id"] == "076-package-v1"
    for relative in index["valid"]:
        document = _loads(CORPUS / relative)
        validator = package_validator if document["schema"] == "seif.package.v1" else lifecycle_validator
        validator.validate(document)
        assert _semantically_valid(document, index), relative


def test_negative_vectors_fail_schema_or_semantics() -> None:
    package_validator, lifecycle_validator = _validators()
    index = _loads(CORPUS / "index.json")
    for relative in index["invalid"]:
        document = _loads(CORPUS / relative)
        validator = package_validator if document["schema"] == "seif.package.v1" else lifecycle_validator
        schema_valid = not list(validator.iter_errors(document))
        assert not schema_valid or not _semantically_valid(document, index), relative


def test_corpus_manifest_binds_index_bytes() -> None:
    manifest = _loads(MANIFEST_PATH)
    matches = [entry for entry in manifest["entries"] if entry["id"] == "076-package-v1"]
    assert len(matches) == 1
    entry = matches[0]
    assert entry["path"] == "corpus/076-package-v1/index.json"
    assert entry["layer"] == "seif.package.v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()
