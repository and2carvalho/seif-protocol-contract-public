"""Independent reference checks for the candidate host-registry corpus."""

from __future__ import annotations

import json
import hashlib
import re
import time
from pathlib import Path
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "065-host-registry"
SCHEMA_PATH = ROOT.parent / "seif-schema" / "experiments" / "host-registry" / "host-registry.schema.json"
MANIFEST_PATH = ROOT / "corpus" / "protocol-conformance-manifest-v0.1.json"
MAX_SAFE_INTEGER = 9007199254740991
LEGACY_STORE = "legacy:unspecified-store"
INDEX_IDENTITY_FIELDS = (
    "module_id",
    "stored_in_workspace",
    "workspace_relative_path",
    "visibility",
    "target_workspace",
    "target_consumer",
    "target_cycle_pattern",
)
# R7: order of the known members of an inserted pending entry.
ENTRY_MEMBER_ORDER = (
    "module_id",
    "visibility",
    "workspace_relative_path",
    "stored_in_workspace",
    "target_workspace",
    "target_consumer",
    "target_cycle_pattern",
    "discovered_at",
    "indexed_at",
)


def _strict_loads(raw: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate_key")
            result[key] = value
        return result

    def integer(token: str) -> int:
        value = int(token)
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("integer_range")
        return value

    def constant(_: str) -> Any:
        raise ValueError("non_json_number")

    return json.loads(raw, object_pairs_hook=pairs, parse_int=integer, parse_constant=constant)


def _canonical(value: Any) -> str:
    """Encode the corpus' integer-and-string JSON subset as canonical UTF-8 text."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("integer_range")
        return str(value)
    if isinstance(value, float):
        if not value == value or value in (float("inf"), float("-inf")):
            raise ValueError("non_finite_number")
        # No vector relies on float spelling; retain deterministic JSON output.
        return json.dumps(value, ensure_ascii=False, allow_nan=False, separators=(",", ":"))
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False, separators=(",", ":"))
    if isinstance(value, list):
        return "[" + ",".join(_canonical(item) for item in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda key: key.encode("utf-16-be", "surrogatepass"))
        return "{" + ",".join(_canonical(key) + ":" + _canonical(value[key]) for key in keys) + "}"
    raise TypeError(type(value).__name__)


def _canonical_workspace_id(workspace_id: str) -> str:
    """I1: remove exactly one trailing ``-umbrella`` when the ID is longer than it."""
    suffix = "-umbrella"
    if len(workspace_id) > len(suffix) and workspace_id.endswith(suffix):
        return workspace_id[: -len(suffix)]
    return workspace_id


def _store(entry: dict[str, Any]) -> str:
    value = entry.get("stored_in_workspace")
    return _canonical_workspace_id(value) if isinstance(value, str) and value else LEGACY_STORE


def _serialize(document: dict[str, Any]) -> str:
    """R7: the output form of every successful write, using only the stdlib."""
    return json.dumps(document, indent=2, ensure_ascii=False)


def _ordered_entry(candidate: dict[str, Any]) -> dict[str, Any]:
    known = {key: candidate[key] for key in ENTRY_MEMBER_ORDER if key in candidate}
    extensions = {key: value for key, value in candidate.items() if key not in known}
    return {**known, **extensions}


def _with_collections(registry: dict[str, Any]) -> dict[str, Any]:
    """R7: collections absent on read are appended, in order, by a successful write."""
    result = dict(registry)
    for key in ("workspaces", "pending_modules"):
        result.setdefault(key, [])
    return result


def _validate_registry(registry: Any, validator: jsonschema.Draft202012Validator) -> None:
    if not isinstance(registry, dict):
        raise ValueError("invalid_registry")
    errors = list(validator.iter_errors(registry))
    if errors:
        raise ValueError("invalid_registry")
    if registry.get("protocol") != "SEIF-REGISTRY-v1":
        raise ValueError("invalid_registry")
    generation = registry.get("generation", 0)
    if isinstance(generation, bool) or not isinstance(generation, int) or not 0 <= generation <= MAX_SAFE_INTEGER:
        raise ValueError("invalid_registry")
    for item in registry.get("pending_modules", []):
        if not isinstance(item, dict):
            raise ValueError("invalid_registry")
    keys = [(_store(item), item["module_id"]) for item in registry.get("pending_modules", [])]
    if len(keys) != len(set(keys)):
        raise ValueError("invalid_registry")


def _identity_value(entry: dict[str, Any], field: str) -> Any:
    value = entry.get(field)
    if field == "stored_in_workspace" and isinstance(value, str) and value:
        return _canonical_workspace_id(value)
    return value


def _apply(raw: str, operation: dict[str, Any], validator: jsonschema.Draft202012Validator) -> tuple[str | None, str | None]:
    try:
        registry = _strict_loads(raw)
        _validate_registry(registry, validator)
        expected = operation["expected_generation"]
        if isinstance(expected, bool) or not isinstance(expected, int) or not 0 <= expected <= MAX_SAFE_INTEGER:
            return None, "invalid"
        observed = registry.get("generation", 0)
        if observed != expected:
            return None, "stale_generation"
        if observed >= MAX_SAFE_INTEGER:
            return None, "invalid"
        kind = operation["type"]
        if kind == "index":
            additions: list[dict[str, Any]] = []
            existing = registry.get("pending_modules", [])
            for candidate in operation.get("entries", []):
                if not isinstance(candidate, dict) or not isinstance(candidate.get("stored_in_workspace"), str) or not candidate["stored_in_workspace"]:
                    return None, "invalid"
                candidate_errors = list(validator.iter_errors({
                    "protocol": "SEIF-REGISTRY-v1", "created_at": "t", "updated_at": "t",
                    "contexts": [], "workspaces": [], "pending_modules": [candidate]
                }))
                if candidate_errors:
                    return None, "invalid"
                key = (_store(candidate), candidate["module_id"])
                if any(_store(item) == LEGACY_STORE and item["module_id"] == candidate["module_id"] for item in existing):
                    return None, "ambiguous_module_id"
                match = next((item for item in existing if (_store(item), item["module_id"]) == key), None)
                if match is not None:
                    if any(_identity_value(match, field) != _identity_value(candidate, field) for field in INDEX_IDENTITY_FIELDS):
                        return None, "collision"
                elif not any((_store(item), item["module_id"]) == key for item in additions):
                    additions.append(_ordered_entry(candidate))
                else:
                    return None, "invalid"
            if not additions:
                return raw, None
            result = _with_collections(registry)
            result["pending_modules"] = [*existing, *additions]
            result["generation"] = observed + 1
            _validate_registry(result, validator)
            return _serialize(result), None
        if kind == "remove":
            module_id = operation.get("module_id")
            store = operation.get("store")
            pending = registry.get("pending_modules", [])
            matches = [item for item in pending if item["module_id"] == module_id]
            if store is None:
                if len(matches) != 1:
                    return None, "ambiguous_module_id"
                target = matches[0]
            else:
                if any(_store(item) == LEGACY_STORE and item["module_id"] == module_id for item in matches):
                    return None, "ambiguous_module_id"
                selected = [item for item in matches if _store(item) == _canonical_workspace_id(store)]
                if len(selected) != 1:
                    return None, "invalid"
                target = selected[0]
            result = _with_collections(registry)
            result["pending_modules"] = [item for item in pending if item is not target]
            result["generation"] = observed + 1
            return _serialize(result), None
        return None, "invalid"
    except (ValueError, TypeError, KeyError, json.JSONDecodeError):
        return None, "invalid_registry"


def _load_vectors() -> dict[str, Any]:
    return json.loads((CORPUS / "vectors.json").read_text(encoding="utf-8"))


def _assert_relative_fixture_paths(value: Any) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if key in {"workspace_relative_path", "path", "root", "store"} and isinstance(child, str):
                assert not child.startswith("/")
                assert re.match(r"^[A-Za-z]:[\\/]", child) is None
            _assert_relative_fixture_paths(child)
    elif isinstance(value, list):
        for child in value:
            _assert_relative_fixture_paths(child)


def test_candidate_schema_and_registry_entry() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema)
    descriptor = json.loads((SCHEMA_PATH.parent / "registry.json").read_text(encoding="utf-8"))
    assert descriptor["status"] == "candidate"
    assert descriptor["types"][0]["protocol"] == "SEIF-REGISTRY-v1"
    valid = _load_vectors()["documents"]["minimal"]
    validator.validate(valid)


def test_document_vectors_and_invalid_rule_codes() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    vectors = _load_vectors()["documents"]
    validator.validate(vectors["same_module_id_two_stores"])
    for key in ("legacy_without_optional_collections", "umbrella_suffix_distinct_stores", "valid_host_hard_limits"):
        validator.validate(vectors[key])
        _validate_registry(vectors[key], validator)
    for case in vectors["invalid"]:
        registry = case["registry"]
        assert case["rule"] in {"R1", "R2", "R3", "R4", "R5", "R6", "R8", "I1"}
        if case["rule"] == "I1":
            try:
                _validate_registry(registry, validator)
            except ValueError as exc:
                assert str(exc) == "invalid_registry"
            else:
                raise AssertionError(f"{case['id']} unexpectedly accepted")
        else:
            assert list(validator.iter_errors(registry)), case["id"]


def test_operation_vectors_match_reference_results() -> None:
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    vectors = _load_vectors()
    _assert_relative_fixture_paths(vectors["documents"])
    for case in vectors["operations"]:
        assert case["rule"] in {"R1", "R6", "R7", "I1", "I2", "I3", "W1", "W4", "W5"}
        try:
            input_registry = _strict_loads(case["registry_bytes_utf8"])
        except (ValueError, json.JSONDecodeError):
            input_registry = None
        if input_registry is not None:
            _assert_relative_fixture_paths(input_registry)
        output, error = _apply(case["registry_bytes_utf8"], case["operation"], validator)
        expected = case["expected"]
        if "error" in expected:
            assert error == expected["error"], case["id"]
            if expected["error"] != "invalid_registry":
                assert expected.get("generation") is not None
                assert case["expected_generation"] == expected["generation"]
        else:
            assert error is None, (case["id"], error)
            assert output == expected["canonical_bytes_utf8"], case["id"]
            if "write" in expected:
                assert (output != case["registry_bytes_utf8"]) is expected["write"], case["id"]
            result = _strict_loads(output or "")
            _validate_registry(result, validator)
            _assert_relative_fixture_paths(result)
            assert result.get("generation", 0) == case["expected_generation"]
            if expected.get("write", True):
                # R7: stdlib reproduction, no trailing newline, order preserved.
                assert output == _serialize(result), case["id"]
                assert not output.endswith("\n") and output.startswith("{\n  \""), case["id"]
                assert "workspaces" in result and "pending_modules" in result, case["id"]
            else:
                assert output == case["registry_bytes_utf8"], case["id"]


def test_large_registry_schema_validation_is_linear_enough() -> None:
    large = _load_vectors()["documents"]["large"]
    raw = _canonical(large).encode("utf-8")
    assert 190_000 <= len(raw) <= 220_000
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.Draft202012Validator(schema)
    started = time.perf_counter()
    value = _strict_loads(raw.decode("utf-8"))
    validator.validate(value)
    elapsed = time.perf_counter() - started
    assert elapsed < 1.0, f"~200 KB registry took {elapsed:.3f}s"


def test_corpus_index_and_conformance_manifest_pin() -> None:
    index = json.loads((CORPUS / "index.json").read_text(encoding="utf-8"))
    assert index["id"] == "065-host-registry"
    assert index["vectors"] == "vectors.json"
    manifest = json.loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    matches = [item for item in manifest["entries"] if item["id"] == "065-host-registry"]
    assert len(matches) == 1
    assert matches[0]["path"] == "corpus/065-host-registry/index.json"
    digest = hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()
    assert matches[0]["sha256"] == digest
