"""SEIF Container Runtime config validators (WORKSPACE-CONFIG, ORCHESTRATION, PROFILE v1).

Plain JSON at umbrella root — not SEIF-ENVELOPE-v1. Schemas:
  docs/schemas/SEIF-WORKSPACE-CONFIG-v1.json
  docs/schemas/SEIF-ORCHESTRATION-v1.json
  docs/schemas/SEIF-WORKSPACE-PROFILE-v1.json
"""

from __future__ import annotations

from typing import Any

WORKSPACE_CONFIG_PROTOCOL = "SEIF-WORKSPACE-CONFIG-v1"
ORCHESTRATION_PROTOCOL = "SEIF-ORCHESTRATION-v1"
PROFILE_PROTOCOL = "SEIF-WORKSPACE-PROFILE-v1"


def _require_protocol(data: dict[str, Any], expected: str) -> list[str]:
    if not isinstance(data, dict):
        return ["document must be a JSON object"]
    proto = data.get("protocol")
    if proto != expected:
        return [f"protocol must be {expected!r}, got {proto!r}"]
    return []


def _valid_workspace_relative_path(value: str) -> bool:
    if not value or value.strip() != value:
        return False
    if any(ord(char) < 32 or ord(char) == 127 for char in value):
        return False
    if value.startswith(("/", "\\")):
        return False
    if len(value) >= 2 and value[0].isalpha() and value[1] == ":":
        return False
    for segment in value.replace("\\", "/").split("/"):
        trimmed = segment.rstrip(" .")
        if not segment or trimmed in (".", "..") or segment != trimmed:
            return False
    return True


def validate_workspace_config(data: dict[str, Any]) -> list[str]:
    errs = _require_protocol(data, WORKSPACE_CONFIG_PROTOCOL)
    cw = data.get("canonical_writer")
    if not isinstance(cw, dict):
        errs.append("canonical_writer object required")
    elif not cw.get("host_label"):
        errs.append("canonical_writer.host_label required")
    gp = data.get("gate_policy")
    if gp is not None and not isinstance(gp, dict):
        errs.append("gate_policy must be an object")
    ap = data.get("adapter_profile")
    if ap is not None and not isinstance(ap, list):
        errs.append("adapter_profile must be an array")
    if "routines" in data:
        routines = data["routines"]
        if not isinstance(routines, dict):
            errs.append("routines must be an object")
        else:
            unknown_routines = set(routines) - {"composition"}
            if unknown_routines:
                errs.append("routines contains unknown properties")
            if "composition" in routines:
                composition = routines["composition"]
                if not isinstance(composition, str) or not _valid_workspace_relative_path(composition):
                    errs.append("routines.composition must be a safe relative path from the workspace root")
    return errs


# SEIF-LINK federation vocabularies (v0.16 SEIF-ORCHESTRATION-v1 $defs). The
# classification markers live ONLY in this tuple literal; help strings are
# derived by join so no bare classification-marker literal appears elsewhere.
_EXPORT_KINDS = ("sovereign_path", "circuit_channel", "engine_workspace")
_CEILINGS = ("PUBLIC", "INTERNAL", "CONFIDENTIAL")
_VIA = ("engine", "hub")


def _validate_export(e: Any, i: int) -> list[str]:
    """Validate one exports[] entry against the v0.16 Export $def."""
    if not isinstance(e, dict):
        return [f"exports[{i}] must be an object"]
    errs: list[str] = []
    if not e.get("name"):
        errs.append(f"exports[{i}].name required")
    kind = e.get("kind")
    if kind not in _EXPORT_KINDS:
        errs.append(f"exports[{i}].kind must be {'|'.join(_EXPORT_KINDS)}")
    if e.get("classification_ceiling") not in _CEILINGS:
        errs.append(f"exports[{i}].classification_ceiling must be {'|'.join(_CEILINGS)}")
    if e.get("via") not in _VIA:
        errs.append(f"exports[{i}].via must be {'|'.join(_VIA)}")
    if kind == "sovereign_path" and not isinstance(e.get("paths"), list):
        errs.append(f"exports[{i}].paths (array) required for kind=sovereign_path")
    if kind == "circuit_channel" and not e.get("channel"):
        errs.append(f"exports[{i}].channel required for kind=circuit_channel")
    return errs


def _validate_peer(p: Any, i: int) -> list[str]:
    """Validate one peers[] entry against the v0.16 Peer/ImportBinding $defs."""
    if not isinstance(p, dict):
        return [f"peers[{i}] must be an object"]
    errs: list[str] = []
    if not p.get("workspace_id"):
        errs.append(f"peers[{i}].workspace_id required")
    if p.get("trust") != "owner_ratified":
        errs.append(f"peers[{i}].trust must be owner_ratified")
    imports = p.get("imports")
    if not isinstance(imports, list):
        errs.append(f"peers[{i}].imports must be an array")
    else:
        for j, b in enumerate(imports):
            if not isinstance(b, dict):
                errs.append(f"peers[{i}].imports[{j}] must be an object")
            elif not b.get("from"):
                errs.append(f"peers[{i}].imports[{j}].from required")
    return errs


def validate_orchestration(data: dict[str, Any]) -> list[str]:
    errs = _require_protocol(data, ORCHESTRATION_PROTOCOL)
    sync = data.get("sync")
    if not isinstance(sync, dict):
        errs.append("sync object required")
    elif sync.get("primary") not in ("engine", "hub", "hybrid"):
        errs.append("sync.primary must be engine|hub|hybrid")
    roles = data.get("roles")
    if roles is not None and not isinstance(roles, dict):
        errs.append("roles must be an object")
    # SEIF-LINK exports[]/peers[] — optional (additive); validated when present.
    exports = data.get("exports")
    if exports is not None:
        if not isinstance(exports, list):
            errs.append("exports must be an array")
        else:
            for i, e in enumerate(exports):
                errs += _validate_export(e, i)
    peers = data.get("peers")
    if peers is not None:
        if not isinstance(peers, list):
            errs.append("peers must be an array")
        else:
            for i, p in enumerate(peers):
                errs += _validate_peer(p, i)
    return errs


def validate_workspace_profile(data: dict[str, Any]) -> list[str]:
    errs = _require_protocol(data, PROFILE_PROTOCOL)
    if not data.get("name"):
        errs.append("name required")
    return errs
