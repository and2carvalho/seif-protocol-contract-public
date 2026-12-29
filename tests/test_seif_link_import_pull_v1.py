"""Conformance tests for SEIF-LINK import-pull (phase B) wire shapes."""

import json
from pathlib import Path

from seif_protocol_contract.seif_link_import_pull_v1 import (
    validate_import_pull_conflict,
    validate_import_pull_request,
    validate_import_pull_response,
    validate_scoped_manifest,
)

_SCHEMA = (
    Path(__file__).resolve().parent.parent
    / "docs"
    / "schemas"
    / "SEIF-LINK-IMPORT-PULL-v1.json"
)

_H64 = "a" * 64
_H64B = "b" * 64
_H64C = "c" * 64


def _entry(**extra):
    return {
        "path": "memory/imported/peer-x/foo.md",
        "source_path": "memory/project_x/foo.md",
        "sha256": _H64,
        "size": 12,
        "classification": "INTERNAL",
        "provenance": "imported",
        **extra,
    }


def _manifest(**extra):
    return {
        "conflict": False,
        "source_workspace_id": "peer-x",
        "export_name": "project_x_memory",
        "mount_as": "memory/imported/peer-x",
        "effective_ceiling": "INTERNAL",
        "nucleus_root": _H64B,
        "manifest_sha256": _H64C,
        "manifest": {"entries": [_entry()]},
        **extra,
    }


def _conflict(**extra):
    return {
        "conflict": True,
        "source_workspace_id": "peer-x",
        "export_name": "project_x_memory",
        "mount_as": "memory/imported/peer-x",
        "upstream_root": _H64,
        "local_imported_root": _H64B,
        "diverged_paths": ["memory/imported/peer-x/foo.md"],
        "resolution": "owner_manual",
        **extra,
    }


# ── schema sanity ────────────────────────────────────────────────────────────

def test_schema_file_parses_and_has_expected_defs():
    schema = json.loads(_SCHEMA.read_text())
    assert schema["title"] == "SEIF-LINK-IMPORT-PULL-v1"
    for d in (
        "ImportPullRequest",
        "ScopedManifest",
        "ScopedManifestEntry",
        "ImportPullConflict",
        "ImportPullResponse",
    ):
        assert d in schema["$defs"], f"schema missing $def {d!r}"


# ── request ──────────────────────────────────────────────────────────────────

def test_request_minimal_valid():
    assert validate_import_pull_request({"from": "project_x_memory"}) == []


def test_request_with_mount_as_valid():
    assert validate_import_pull_request(
        {"from": "project_x_memory", "mount_as": "memory/imported/peer-x"}
    ) == []


def test_request_rejects_missing_from():
    assert validate_import_pull_request({"mount_as": "x"}) != []


def test_request_rejects_unknown_field():
    assert validate_import_pull_request({"from": "x", "ceiling": "PUBLIC"}) != []


def test_request_rejects_empty_mount_as():
    assert validate_import_pull_request({"from": "x", "mount_as": ""}) != []


# ── scoped manifest (clean) ──────────────────────────────────────────────────

def test_scoped_manifest_valid():
    assert validate_scoped_manifest(_manifest()) == []


def test_scoped_manifest_via_response_dispatch():
    assert validate_import_pull_response(_manifest()) == []


def test_scoped_manifest_rejects_conflict_true():
    assert validate_scoped_manifest(_manifest(conflict=True)) != []


def test_scoped_manifest_rejects_bad_root():
    assert validate_scoped_manifest(_manifest(nucleus_root="zzz")) != []


def test_scoped_manifest_rejects_bad_effective_ceiling():
    assert validate_scoped_manifest(_manifest(effective_ceiling="SECRET")) != []


def test_entry_requires_source_path_for_audit():
    m = _manifest()
    del m["manifest"]["entries"][0]["source_path"]
    assert validate_scoped_manifest(m) != []


def test_entry_requires_imported_provenance():
    # INV-CANONICAL-WRITER: imported content is never {id}'s authorship.
    m = _manifest()
    m["manifest"]["entries"][0]["provenance"] = "authored"
    assert validate_scoped_manifest(m) != []


def test_entry_rejects_bad_sha256():
    m = _manifest()
    m["manifest"]["entries"][0]["sha256"] = "nothex"
    assert validate_scoped_manifest(m) != []


def test_entry_rejects_bad_classification():
    m = _manifest()
    m["manifest"]["entries"][0]["classification"] = "TOP"
    assert validate_scoped_manifest(m) != []


# ── conflict report (A26 / D5) ───────────────────────────────────────────────

def test_conflict_valid():
    assert validate_import_pull_conflict(_conflict()) == []


def test_conflict_via_response_dispatch():
    assert validate_import_pull_response(_conflict()) == []


def test_conflict_rejects_auto_resolution():
    # A26: the only safe resolution is owner_manual — never auto-arbitrate.
    assert validate_import_pull_conflict(_conflict(resolution="last_writer_wins")) != []


def test_conflict_requires_both_roots():
    c = _conflict()
    del c["upstream_root"]
    assert validate_import_pull_conflict(c) != []


def test_response_rejects_missing_discriminant():
    assert validate_import_pull_response({"source_workspace_id": "peer-x"}) != []
