"""SEIF-LINK import-pull validators (phase B, E5 / D3, D5).

Wire shapes for POST /v1/workspaces/{id}/links/{peer}/import-pull — the scoped
manifest the engine EMITS (not materializes) and the conflict report it returns
on a diverged re-pull. Schema: docs/schemas/SEIF-LINK-IMPORT-PULL-v1.json.

Anchor: DESIGN-MEMO-2026-06-01-seif-link-federation §4 (A15 fail-closed) +
§6 (A26 / INV-CANONICAL-WRITER). Plain JSON over the wire — not SEIF-ENVELOPE-v1.
"""

from __future__ import annotations

import re
from typing import Any

# Classification markers live ONLY in this tuple literal; help/error strings are
# derived by join so no bare classification-marker literal appears elsewhere.
_CEILINGS = ("PUBLIC", "INTERNAL", "CONFIDENTIAL")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


def _require_sha256(value: Any, label: str) -> list[str]:
    if not isinstance(value, str) or not _SHA256_RE.match(value):
        return [f"{label} must be a 64-char lowercase hex sha256"]
    return []


def validate_import_pull_request(data: Any) -> list[str]:
    """Validate the import-pull request body ({from, mount_as})."""
    if not isinstance(data, dict):
        return ["import-pull request must be a JSON object"]
    errs: list[str] = []
    if not data.get("from"):
        errs.append("from (export name) required")
    # mount_as is required for sovereign_path imports; the engine knows the
    # export kind, so the contract validator only type-checks it when present.
    mount_as = data.get("mount_as")
    if mount_as is not None and (not isinstance(mount_as, str) or not mount_as):
        errs.append("mount_as must be a non-empty string when present")
    for k in data:
        if k not in ("from", "mount_as"):
            errs.append(f"unknown field {k!r}")
    return errs


def _validate_scoped_entry(e: Any, i: int) -> list[str]:
    """Validate one scoped manifest entry against the ScopedManifestEntry $def."""
    if not isinstance(e, dict):
        return [f"manifest.entries[{i}] must be an object"]
    errs: list[str] = []
    if not e.get("path"):
        errs.append(f"manifest.entries[{i}].path required")
    if not e.get("source_path"):
        errs.append(f"manifest.entries[{i}].source_path required (audit provenance)")
    errs += _require_sha256(e.get("sha256"), f"manifest.entries[{i}].sha256")
    size = e.get("size")
    if size is not None and (not isinstance(size, int) or isinstance(size, bool) or size < 0):
        errs.append(f"manifest.entries[{i}].size must be a non-negative integer")
    if e.get("classification") not in _CEILINGS:
        errs.append(f"manifest.entries[{i}].classification must be {'|'.join(_CEILINGS)}")
    if e.get("provenance") != "imported":
        errs.append(f"manifest.entries[{i}].provenance must be 'imported'")
    return errs


def validate_scoped_manifest(data: Any) -> list[str]:
    """Validate a clean (conflict=false) scoped manifest response."""
    if not isinstance(data, dict):
        return ["scoped manifest must be a JSON object"]
    errs: list[str] = []
    if data.get("conflict") is not False:
        errs.append("conflict must be false on a scoped manifest")
    if not data.get("source_workspace_id"):
        errs.append("source_workspace_id required")
    if not data.get("export_name"):
        errs.append("export_name required")
    if not data.get("mount_as"):
        errs.append("mount_as required")
    if data.get("effective_ceiling") not in _CEILINGS:
        errs.append(f"effective_ceiling must be {'|'.join(_CEILINGS)}")
    errs += _require_sha256(data.get("nucleus_root"), "nucleus_root")
    errs += _require_sha256(data.get("manifest_sha256"), "manifest_sha256")
    manifest = data.get("manifest")
    if not isinstance(manifest, dict):
        errs.append("manifest object required")
    else:
        entries = manifest.get("entries")
        if not isinstance(entries, list):
            errs.append("manifest.entries must be an array")
        else:
            for i, e in enumerate(entries):
                errs += _validate_scoped_entry(e, i)
    return errs


def validate_import_pull_conflict(data: Any) -> list[str]:
    """Validate a conflict (conflict=true) re-pull report (A26 / D5)."""
    if not isinstance(data, dict):
        return ["conflict report must be a JSON object"]
    errs: list[str] = []
    if data.get("conflict") is not True:
        errs.append("conflict must be true on a conflict report")
    if not data.get("source_workspace_id"):
        errs.append("source_workspace_id required")
    if not data.get("export_name"):
        errs.append("export_name required")
    if not data.get("mount_as"):
        errs.append("mount_as required")
    errs += _require_sha256(data.get("upstream_root"), "upstream_root")
    errs += _require_sha256(data.get("local_imported_root"), "local_imported_root")
    if not isinstance(data.get("diverged_paths"), list):
        errs.append("diverged_paths must be an array")
    if data.get("resolution") != "owner_manual":
        errs.append("resolution must be 'owner_manual' (A26 — never auto-arbitrate)")
    return errs


def validate_import_pull_response(data: Any) -> list[str]:
    """Dispatch on the `conflict` discriminant to the right response validator."""
    if not isinstance(data, dict):
        return ["import-pull response must be a JSON object"]
    conflict = data.get("conflict")
    if conflict is True:
        return validate_import_pull_conflict(data)
    if conflict is False:
        return validate_scoped_manifest(data)
    return ["import-pull response must carry a boolean `conflict` discriminant"]
