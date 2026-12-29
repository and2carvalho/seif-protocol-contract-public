"""Minimum cross-implementation corpus tests for sync-manifest v0.5 and v0.6.

Decision: c20-decision-2026-12-28-sweep-lote-2#7 (review: 2027-01-31).
Covers the live wire format produced by seif-cli and consumed by seif-engine.
"""

from __future__ import annotations

import json
import re
from pathlib import Path

import jsonschema
import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "sync"
SCHEMAS = Path(__file__).resolve().parents[1] / "docs" / "schemas"
SCHEMA_V05 = SCHEMAS / "sync-manifest-v0.5.json"
SCHEMA_V06 = SCHEMAS / "sync-manifest-v0.6.json"

_HEX64 = re.compile(r"^[a-f0-9]{64}$")
_CLASSIFICATIONS = {"PUBLIC", "INTERNAL", "CONFIDENTIAL"}


def _load(path: Path) -> dict:
    return json.loads(path.read_text(encoding="utf-8"))


def _validate_v06_manifest(m: dict) -> None:
    allowed = {"entries", "base_manifest_sha256", "removed_paths", "nucleus"}
    assert isinstance(m, dict)
    assert set(m.keys()) <= allowed, f"unexpected keys: {set(m.keys()) - allowed}"
    assert "entries" in m and isinstance(m["entries"], list)
    for entry in m["entries"]:
        assert isinstance(entry, dict)
        assert {"path", "sha256", "size"} <= set(entry.keys())
        assert set(entry.keys()) <= {"path", "sha256", "size", "classification"}
        assert isinstance(entry["path"], str) and len(entry["path"]) > 0
        assert isinstance(entry["sha256"], str) and _HEX64.match(entry["sha256"])
        assert isinstance(entry["size"], int) and not isinstance(entry["size"], bool)
        assert entry["size"] >= 0
        if "classification" in entry:
            assert entry["classification"] in _CLASSIFICATIONS
    if "base_manifest_sha256" in m:
        assert isinstance(m["base_manifest_sha256"], str)
        assert _HEX64.match(m["base_manifest_sha256"])
    if "removed_paths" in m:
        assert isinstance(m["removed_paths"], list)
        assert all(isinstance(p, str) and len(p) > 0 for p in m["removed_paths"])
    if "nucleus" in m and m["nucleus"] is not None:
        nuc = m["nucleus"]
        assert isinstance(nuc, dict)
        assert set(nuc.keys()) <= {"parent", "root", "signature"}
        for key in ("parent", "root"):
            if key in nuc and nuc[key] is not None:
                assert isinstance(nuc[key], str)
        if "signature" in nuc and nuc["signature"] is not None:
            assert isinstance(nuc["signature"], dict)


def test_v06_schema_exists_and_matches_fields():
    doc = _load(SCHEMA_V06)
    assert doc["required"] == ["entries"]
    assert "base_manifest_sha256" in doc["properties"]
    assert "removed_paths" in doc["properties"]
    assert doc["properties"]["nucleus"]["additionalProperties"] is False


def test_corpus_fixtures_validate_against_json_schemas():
    schema_v05 = _load(SCHEMA_V05)
    schema_v06 = _load(SCHEMA_V06)
    v05 = _load(FIXTURES / "push-manifest-minimal.json")
    v06 = _load(FIXTURES / "push-manifest-v06-delta.json")
    jsonschema.validate(instance=v05, schema=schema_v05)
    jsonschema.validate(instance=v05, schema=schema_v06)
    jsonschema.validate(instance=v06, schema=schema_v06)
    _validate_v06_manifest(v05)
    _validate_v06_manifest(v06)


def test_v06_delta_rejected_by_v05_schema():
    schema_v05 = _load(SCHEMA_V05)
    v06 = _load(FIXTURES / "push-manifest-v06-delta.json")
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=v06, schema=schema_v05)


@pytest.mark.parametrize(
    "bad",
    [
        {"memory": []},
        {"entries": [], "base_manifest_sha256": "SHORT"},
        {"entries": [], "removed_paths": [""]},
        {"entries": [], "removed_paths": "not-a-list"},
        {"entries": [{"path": ".seif/a", "sha256": "a" * 64, "size": 1, "classification": "SECRET"}]},
        {"entries": [{"path": ".seif/a", "sha256": "a" * 64, "size": True}]},
        {"entries": [], "nucleus": {"parent": None, "unexpected": 1}},
        {"entries": [], "nucleus": {"parent": 123}},
        {"entries": [], "unexpected_field": 1},
    ],
)
def test_corpus_rejects_invalid_v06_manifests(bad):
    schema_v06 = _load(SCHEMA_V06)
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.validate(instance=bad, schema=schema_v06)
    with pytest.raises(AssertionError):
        _validate_v06_manifest(bad)
