"""Integrity and authority checks for the vendored canonical schema bundle."""

from __future__ import annotations

import json
import subprocess
import sys
from importlib.resources import files
from pathlib import Path

from seif_protocol_contract.envelope_v1 import (
    BODY_ENCODINGS,
    DEFAULT_BODY_ENCODING,
    FRONTMATTER_KEY_ORDER,
    REQUIRED_FRONTMATTER,
    ROUTING_BODY_KEYS,
    SCOPE_V3,
    VOLATILE_FRONTMATTER_KEYS,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
PACKAGE = files("seif_protocol_contract")
VENDOR = PACKAGE.joinpath("_vendor")
BUNDLE = VENDOR.joinpath("seif_schema_bundle")


def _json(resource) -> dict:
    return json.loads(resource.read_text(encoding="utf-8"))


def test_vendor_lock_pins_requested_release() -> None:
    lock = _json(VENDOR.joinpath("seif-schema.lock.json"))
    manifest = _json(BUNDLE.joinpath("bundle-manifest.json"))
    assert lock["protocol"] == "SEIF-SCHEMA-VENDOR-LOCK-v1"
    assert lock["source_repo"] == "https://github.com/and2carvalho/seif-schema"
    assert lock["version"] == manifest["version"]
    assert lock["release"] == f"v{manifest['version']}"
    assert len(lock["commit"]) == 40
    assert lock["tree_sha256"] == manifest["tree_sha256"]
    assert lock["bundle_path"] == "seif_schema_bundle"


def test_runtime_contract_is_loaded_from_bundle() -> None:
    canonical = _json(BUNDLE.joinpath("canonicalization.json"))
    assert FRONTMATTER_KEY_ORDER == tuple(canonical["frontmatter_key_order"])
    assert REQUIRED_FRONTMATTER == frozenset(canonical["required_frontmatter"])
    assert ROUTING_BODY_KEYS == frozenset(canonical["routing_body_keys"])
    assert VOLATILE_FRONTMATTER_KEYS == frozenset(canonical["volatile_keys"])
    assert BODY_ENCODINGS == frozenset(canonical["body_encodings"])
    assert DEFAULT_BODY_ENCODING == canonical["default_body_encoding"]
    assert SCOPE_V3 == canonical["hash_scope"]


def test_local_vendor_verifier() -> None:
    proc = subprocess.run(
        [sys.executable, str(REPO_ROOT / "scripts" / "verify-vendored-seif-schema.py")],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
    )
    assert proc.returncode == 0, proc.stderr
    assert "bundle verified" in proc.stdout


def test_legacy_schema_document_is_only_a_historical_pointer() -> None:
    snapshot = _json(
        REPO_ROOT / "docs" / "schemas" / "SEIF-ENVELOPE-v1.json"
    )
    assert snapshot["deprecated"] is True
    assert "NON-AUTHORITATIVE" in snapshot["description"]
    assert snapshot["x-canonical-pointer"]["schema"].endswith(
        "_vendor/seif_schema_bundle/envelope.schema.json"
    )
