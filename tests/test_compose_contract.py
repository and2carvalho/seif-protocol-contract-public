"""Contract tests: SEIF-COMPOSE-v1 + POD-NUCLEUS-REF (non-HTTP orchestration)."""

from __future__ import annotations

import json
import re
from pathlib import Path

SCHEMAS = Path(__file__).resolve().parents[1] / "docs" / "schemas"
_UMBRELLA_COMPOSE = (
    Path(__file__).resolve().parents[2]
    / "docs" / "examples" / "seif-compose.reference.json"
)
_HEX64 = re.compile(r"^[a-f0-9]{64}$")


def test_compose_schema_declares_protocol():
    doc = json.loads((SCHEMAS / "SEIF-COMPOSE-v1.json").read_text(encoding="utf-8"))
    assert doc["properties"]["protocol"]["const"] == "SEIF-COMPOSE-v1"


def test_nucleus_ref_schema():
    doc = json.loads((SCHEMAS / "SEIF-POD-NUCLEUS-REF-v1.json").read_text(encoding="utf-8"))
    assert doc["properties"]["protocol"]["const"] == "SEIF-POD-NUCLEUS-REF-v1"


def test_umbrella_reference_compose_when_present():
    if not _UMBRELLA_COMPOSE.is_file():
        return
    data = json.loads(_UMBRELLA_COMPOSE.read_text(encoding="utf-8"))
    assert data["protocol"] == "SEIF-COMPOSE-v1"
    assert data.get("pod_id")
    assert len(data.get("workspaces") or []) >= 1
    for ws in data["workspaces"]:
        assert ws.get("image", {}).get("workspace_id")


def test_compose_push_uses_sync_not_compose_api():
    """Anti-syncopathy: no /v1/compose in contract repo."""
    spec = (Path(__file__).resolve().parents[1] / "protocol-spec-v0.md").read_text(encoding="utf-8")
    assert "/v1/compose" not in spec
