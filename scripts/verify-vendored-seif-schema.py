#!/usr/bin/env python3
"""Verify the packaged seif-schema bundle against its manifest and vendor lock."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
VENDOR_ROOT = ROOT / "src" / "seif_protocol_contract" / "_vendor"
LOCK_PATH = VENDOR_ROOT / "seif-schema.lock.json"


def _sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def verify() -> None:
    lock = json.loads(LOCK_PATH.read_text(encoding="utf-8"))
    required_lock_keys = {"source_repo", "version", "commit", "tree_sha256", "bundle_path"}
    missing = required_lock_keys - set(lock)
    if missing:
        raise ValueError(f"vendor lock missing keys: {sorted(missing)}")
    if len(lock["commit"]) != 40:
        raise ValueError("vendor lock commit must be a full 40-character SHA")

    bundle = VENDOR_ROOT / lock["bundle_path"]
    manifest = json.loads((bundle / "bundle-manifest.json").read_text(encoding="utf-8"))
    if manifest["version"] != lock["version"]:
        raise ValueError("bundle version does not match vendor lock")
    if lock.get("release") != f"v{lock['version']}":
        raise ValueError("vendor lock release does not match version")
    if manifest["tree_sha256"] != lock["tree_sha256"]:
        raise ValueError("bundle manifest tree_sha256 does not match vendor lock")

    expected_hashes = manifest["files"]
    actual_files = {
        path.relative_to(bundle).as_posix()
        for path in bundle.rglob("*")
        if path.is_file() and path.name != "bundle-manifest.json"
    }
    if actual_files != set(expected_hashes):
        raise ValueError(
            "vendored bundle inventory differs from manifest: "
            f"missing={sorted(set(expected_hashes) - actual_files)}, "
            f"extra={sorted(actual_files - set(expected_hashes))}"
        )

    actual_hashes = {name: _sha256(bundle / name) for name in sorted(actual_files)}
    mismatches = [
        name for name, digest in actual_hashes.items() if digest != expected_hashes[name]
    ]
    if mismatches:
        raise ValueError(f"vendored bundle file hash mismatch: {mismatches}")

    tree_input = "".join(
        f"{name}\0{actual_hashes[name]}\n" for name in sorted(actual_hashes)
    ).encode()
    actual_tree = hashlib.sha256(tree_input).hexdigest()
    if actual_tree != lock["tree_sha256"]:
        raise ValueError(
            f"vendored bundle tree mismatch: {actual_tree} != {lock['tree_sha256']}"
        )


if __name__ == "__main__":
    verify()
    print("vendored seif-schema bundle verified")
