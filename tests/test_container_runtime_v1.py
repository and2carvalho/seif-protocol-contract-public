"""Conformance tests for container-runtime plain JSON protocols."""

import json
from pathlib import Path

import jsonschema
import pytest

from seif_protocol_contract.container_runtime_v1 import (
    validate_orchestration,
    validate_workspace_config,
    validate_workspace_profile,
)

_FIX = Path(__file__).resolve().parent / "fixtures" / "container-runtime"
SAFE_COMPOSITION_PATHS = ("routines/composition.json", "a/b.json")
UNSAFE_COMPOSITION_PATHS = (
    "",
    " ",
    "/etc/passwd",
    "//server/share",
    "\\\\server\\share",
    "C:",
    "C:relative.json",
    "C:/outside.json",
    "C:\\outside.json",
    "./composition.json",
    "a//b.json",
    "a/",
    "../outside.json",
    "..",
    "a/b/..",
    "routines/../../outside.json",
    "a\\..\\b.json",
    "a/.. /b.json",
    "a/child. /b.json",
    " leading-space",
    "trailing-space ",
    "a\nb.json",
    "a\x00b.json",
    "a\x1cb.json",
)


def test_workspace_config_valid_fixture():
    data = json.loads((_FIX / "workspace-config.valid.json").read_text())
    assert validate_workspace_config(data) == []


def test_workspace_config_rejects_bad_protocol():
    assert validate_workspace_config({"protocol": "NOPE"}) != []


def test_workspace_config_python_and_schema_path_rules_match():
    schema = json.loads(
        (_FIX.parents[2] / "docs" / "schemas" / "SEIF-WORKSPACE-CONFIG-v1.json").read_text()
    )
    validator = jsonschema.Draft202012Validator(schema)
    base = {
        "protocol": "SEIF-WORKSPACE-CONFIG-v1",
        "canonical_writer": {"host_label": "fixture"},
    }
    for path in SAFE_COMPOSITION_PATHS:
        data = {**base, "routines": {"composition": path}}
        assert validate_workspace_config(data) == []
        validator.validate(data)
    for path in UNSAFE_COMPOSITION_PATHS:
        data = {**base, "routines": {"composition": path}}
        python_rejects = bool(validate_workspace_config(data))
        schema_rejects = bool(list(validator.iter_errors(data)))
        assert python_rejects == schema_rejects, f"path rules disagree for {path!r}"
        assert python_rejects, f"unsafe path accepted: {path!r}"


@pytest.mark.parametrize("routines", [{"composition": "safe.json", "extra": 1}, "invalid", None])
def test_workspace_config_rejects_invalid_routines_shape(routines):
    data = {
        "protocol": "SEIF-WORKSPACE-CONFIG-v1",
        "canonical_writer": {"host_label": "fixture"},
        "routines": routines,
    }
    schema = json.loads(
        (_FIX.parents[2] / "docs" / "schemas" / "SEIF-WORKSPACE-CONFIG-v1.json").read_text()
    )
    validator = jsonschema.Draft202012Validator(schema)
    assert validate_workspace_config(data)
    assert list(validator.iter_errors(data))


def test_orchestration_minimal():
    data = {
        "protocol": "SEIF-ORCHESTRATION-v1",
        "sync": {"primary": "hybrid"},
    }
    assert validate_orchestration(data) == []


def test_profile_minimal():
    data = {"protocol": "SEIF-WORKSPACE-PROFILE-v1", "name": "owner-dev"}
    assert validate_workspace_profile(data) == []


# ── SEIF-LINK exports[]/peers[] (v0.16) — additive validation ────────────────

def _orch(**extra):
    return {"protocol": "SEIF-ORCHESTRATION-v1", "sync": {"primary": "hybrid"}, **extra}


def test_orchestration_without_exports_peers_still_valid():
    # Additive: existing orchestration.json (no exports/peers) must still pass.
    assert validate_orchestration(_orch()) == []


def test_orchestration_valid_export_sovereign_path():
    data = _orch(exports=[{
        "name": "project_x_memory", "kind": "sovereign_path",
        "paths": ["memory/project_x_*"], "classification_ceiling": "INTERNAL", "via": "engine",
    }])
    assert validate_orchestration(data) == []


def test_orchestration_valid_export_circuit_channel():
    data = _orch(exports=[{
        "name": "handoff", "kind": "circuit_channel", "channel": "bus/handoff",
        "classification_ceiling": "PUBLIC", "via": "hub",
    }])
    assert validate_orchestration(data) == []


def test_orchestration_valid_peer():
    data = _orch(peers=[{
        "workspace_id": "org/admin-docs", "trust": "owner_ratified",
        "imports": [{"from": "project_x_memory", "mount_as": "memory/imported/project_x"}],
    }])
    assert validate_orchestration(data) == []


def test_orchestration_rejects_bad_export_kind_and_ceiling():
    data = _orch(exports=[{"name": "x", "kind": "weird", "classification_ceiling": "TOPSECRET", "via": "engine"}])
    errs = validate_orchestration(data)
    assert any("kind" in e for e in errs)
    assert any("classification_ceiling" in e for e in errs)


def test_orchestration_rejects_sovereign_path_without_paths():
    data = _orch(exports=[{"name": "x", "kind": "sovereign_path", "classification_ceiling": "INTERNAL", "via": "engine"}])
    assert any("paths" in e for e in validate_orchestration(data))


def test_orchestration_rejects_peer_bad_trust_and_missing_import_from():
    data = _orch(peers=[{"workspace_id": "ws_b", "trust": "self_signed", "imports": [{"mount_as": "x"}]}])
    errs = validate_orchestration(data)
    assert any("trust" in e for e in errs)
    assert any("from" in e for e in errs)


def test_orchestration_rejects_non_array_exports():
    assert any("exports must be an array" in e for e in validate_orchestration(_orch(exports="nope")))
