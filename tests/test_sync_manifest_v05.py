"""Contract tests: sync manifest v0.5 shape (Python + Go parity anchor)."""

from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

FIXTURES = Path(__file__).resolve().parent / "fixtures" / "sync"
SCHEMA = Path(__file__).resolve().parents[1] / "docs" / "schemas" / "sync-manifest-v0.5.json"

_HEX64 = re.compile(r"^[a-f0-9]{64}$")


def _load(name: str) -> dict:
    return json.loads((FIXTURES / name).read_text(encoding="utf-8"))


def _assert_v05_manifest(m: dict) -> None:
    assert isinstance(m, dict)
    assert "entries" in m
    assert "memory" not in m and "cycles" not in m
    for e in m["entries"]:
        assert "path" in e and "sha256" in e and "size" in e
        assert _HEX64.match(e["sha256"])
        assert e["size"] >= 0
    if "nucleus" in m and m["nucleus"] is not None:
        nuc = m["nucleus"]
        assert isinstance(nuc, dict)
        assert set(nuc.keys()) <= {"parent"}
        if "parent" in nuc and nuc["parent"] is not None:
            assert isinstance(nuc["parent"], str)


def test_minimal_fixture_is_v05():
    _assert_v05_manifest(_load("push-manifest-minimal.json"))


def test_schema_file_exists():
    assert SCHEMA.is_file()
    doc = json.loads(SCHEMA.read_text(encoding="utf-8"))
    assert doc["required"] == ["entries"]


@pytest.mark.parametrize("bad", [
    {"memory": []},
    {"entries": [{"path": ".seif/x", "sha256": "SHORT", "size": 1}]},
    {"entries": [{"sha256": "a" * 64, "size": 1}]},
])
def test_rejects_v04_and_invalid(bad):
    with pytest.raises(AssertionError):
        _assert_v05_manifest(bad)
