#!/usr/bin/env python3
"""Generate the SEIF-INCLUSION-PROOF-v1 golden parity corpus.

Reference module (source of truth):
    src/seif_protocol_contract/inclusion_proof_v1.py

Schema:
    docs/schemas/SEIF-INCLUSION-PROOF-v1.json

Layout:
    tests/fixtures/inclusion_proof/manifest.json
    tests/fixtures/inclusion_proof/fixtures/<NNN>-<slug>.json

Each fixture carries the wire envelope (``input_body``) plus a derived
``expected`` block: the canonical-bytes hash of the envelope, the leaf+root
hashes the envelope's path is supposed to reconstruct, and the canonical-bytes
hash of the STH payload. Cross-language consumers (Python + Go + others)
reproduce all four hashes from the same ``input_body`` to prove parity.

Determinism: a fixed Ed25519 seed (``0x77`` x 32) signs every STH, a fixed
RFC3339 timestamp anchors ``tree_head_signed_at``, and the raw leaf bytes are
``b"leaf-<i>"`` so re-running the generator produces byte-identical output.
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey  # noqa: E402
from cryptography.hazmat.primitives.serialization import (  # noqa: E402
    Encoding,
    PublicFormat,
)

from seif_protocol_contract.inclusion_proof_v1 import (  # noqa: E402
    PROTOCOL_ID,
    SCHEMA_ID,
    canonical_envelope_hash,
    canonical_sth_payload,
    canonicalize_envelope,
)

CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "inclusion_proof"
FIXTURES_DIR = CORPUS_DIR / "fixtures"

SPEC_VERSION = "inclusion-proof-v1"
SCOPE = "envelope_canonical_bytes_plus_sth_payload_bytes"

# Determinism anchors.
_FIXED_SIGNED_AT = "2026-05-27T16:00:00Z"
_FIXED_SEED = bytes.fromhex("77" * 32)
_FIXED_ENTRY_IDS = {
    1: "log_aaaaaaaa-aaaa-4aaa-8aaa-aaaaaaaaaaa1",
    2: "log_bbbbbbbb-bbbb-4bbb-8bbb-bbbbbbbbbbb2",
    3: "log_cccccccc-cccc-4ccc-8ccc-ccccccccccc3",
    4: "log_dddddddd-dddd-4ddd-8ddd-ddddddddddd4",
}

# RFC-6962 §2.1 domain-separation prefixes.
_LEAF_PREFIX = b"\x00"
_NODE_PREFIX = b"\x01"


def _leaf_hash(raw: bytes) -> bytes:
    return hashlib.sha256(_LEAF_PREFIX + raw).digest()


def _node_hash(left: bytes, right: bytes) -> bytes:
    return hashlib.sha256(_NODE_PREFIX + left + right).digest()


def _merkle_root(leaves: list[bytes]) -> bytes:
    if not leaves:
        raise ValueError("empty leaves")
    level = list(leaves)
    while len(level) > 1:
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(_node_hash(level[i], level[i + 1]))
        if len(level) % 2 == 1:
            nxt.append(level[-1])
        level = nxt
    return level[0]


def _audit_path(leaves: list[bytes], index: int) -> list[dict[str, str]]:
    """Return [{sibling_hash, side}] from leaf to root.

    side is the side the sibling sits on at each level:
      pos even (left child)  -> sibling on the RIGHT  -> side='R'
      pos odd  (right child) -> sibling on the LEFT   -> side='L'
    """
    if not 0 <= index < len(leaves):
        raise ValueError(f"index {index} out of range")
    out: list[dict[str, str]] = []
    level = list(leaves)
    pos = index
    while len(level) > 1:
        if pos % 2 == 0:
            if pos + 1 < len(level):
                out.append({"sibling_hash": level[pos + 1].hex(), "side": "R"})
        else:
            out.append({"sibling_hash": level[pos - 1].hex(), "side": "L"})
        nxt = []
        for i in range(0, len(level) - 1, 2):
            nxt.append(_node_hash(level[i], level[i + 1]))
        if len(level) % 2 == 1:
            nxt.append(level[-1])
        level = nxt
        pos //= 2
    return out


def _build_anchored(*, slug: str, description: str, tree_size: int,
                    leaf_index: int) -> dict:
    raw_leaves = [f"leaf-{i}".encode("utf-8") for i in range(tree_size)]
    leaf_hashes = [_leaf_hash(r) for r in raw_leaves]
    target_leaf_hash = leaf_hashes[leaf_index]
    root = _merkle_root(leaf_hashes)
    path = _audit_path(leaf_hashes, leaf_index)

    priv = Ed25519PrivateKey.from_private_bytes(_FIXED_SEED)
    pub_bytes = priv.public_key().public_bytes(
        encoding=Encoding.Raw, format=PublicFormat.Raw,
    )
    sth_payload = canonical_sth_payload(tree_size, root.hex(), _FIXED_SIGNED_AT)
    sig = priv.sign(sth_payload)

    envelope = {
        "protocol": PROTOCOL_ID,
        "entry_id": _FIXED_ENTRY_IDS[leaf_index + 1],
        "leaf_index": leaf_index,
        "tree_size": tree_size,
        "tree_head_signed_at": _FIXED_SIGNED_AT,
        "tree_head_signature": base64.b64encode(sig).decode("ascii"),
        "tree_head_pubkey_b64": base64.b64encode(pub_bytes).decode("ascii"),
        "audit_path": path,
        "status": "anchored",
    }
    expected = {
        "envelope_canonical_hash": canonical_envelope_hash(envelope),
        "leaf_hash": target_leaf_hash.hex(),
        "tree_head_hash": root.hex(),
        "sth_canonical_payload_hash": hashlib.sha256(sth_payload).hexdigest(),
        "protocol": PROTOCOL_ID,
    }
    return {
        "name": slug,
        "description": description,
        "scope": SCOPE,
        "input_body": envelope,
        "expected": expected,
    }


def _build_pending(*, slug: str, description: str) -> dict:
    priv = Ed25519PrivateKey.from_private_bytes(_FIXED_SEED)
    pub_bytes = priv.public_key().public_bytes(
        encoding=Encoding.Raw, format=PublicFormat.Raw,
    )
    # Pending mode: leaf not yet in any STH. The envelope still carries the
    # latest STH the server saw so the client knows which tree it polls
    # against. tree_size here is the latest STH the server signed (which does
    # NOT include this leaf yet); leaf_index is reserved at 0 (not meaningful
    # until anchored). audit_path is empty. poll_url tells the client where to
    # re-fetch.
    tree_size = 0
    # Empty-log STH payload — never actually emitted by the live server (the
    # /sth endpoint 404s on empty); used here only to keep the envelope shape
    # uniform for parity testing. The signature is over the canonical bytes
    # below so verifiers can still round-trip.
    sth_payload = canonical_sth_payload(tree_size, "0" * 64, _FIXED_SIGNED_AT)
    sig = priv.sign(sth_payload)
    envelope = {
        "protocol": PROTOCOL_ID,
        "entry_id": "log_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5",
        "leaf_index": 0,
        "tree_size": tree_size,
        "tree_head_signed_at": _FIXED_SIGNED_AT,
        "tree_head_signature": base64.b64encode(sig).decode("ascii"),
        "tree_head_pubkey_b64": base64.b64encode(pub_bytes).decode("ascii"),
        "audit_path": [],
        "status": "pending",
        "poll_url": (
            "https://log.seifprotocol.com/v1/log/proof/"
            "log_eeeeeeee-eeee-4eee-8eee-eeeeeeeeeee5"
        ),
    }
    expected = {
        "envelope_canonical_hash": canonical_envelope_hash(envelope),
        "sth_canonical_payload_hash": hashlib.sha256(sth_payload).hexdigest(),
        "protocol": PROTOCOL_ID,
    }
    return {
        "name": slug,
        "description": description,
        "scope": SCOPE,
        "input_body": envelope,
        "expected": expected,
    }


def _build_error_422() -> dict:
    body = {
        "protocol": "SEIF-ERROR-v1",
        "error": {
            "code": "entry_not_found",
            "message": "no log entry with that id",
            "request_id": "req-fixture-004",
        },
        "http_status": 404,
    }
    return {
        "name": "004-error-422-entry-not-found",
        "description": (
            "Error response shape when the entry id is unknown (HTTP 404). "
            "Carries SEIF-ERROR-v1, not SEIF-INCLUSION-PROOF-v1, so the "
            "inclusion-proof schema validator MUST reject this body - this "
            "is the negative test the contract suite uses to prove the "
            "schema doesn't accept arbitrary objects."
        ),
        "scope": SCOPE,
        "input_body": body,
        "expected": {
            "envelope_canonical_hash": canonical_envelope_hash(body),
            "protocol": "SEIF-ERROR-v1",
        },
    }


_CASES: list[dict] = [
    _build_anchored(
        slug="001-anchored-small-tree",
        description=(
            "tree_size=4, leaf_index=2. Non-trivial audit_path with 2 "
            "levels - exercises both sides (R then L) and reconstruction."
        ),
        tree_size=4,
        leaf_index=2,
    ),
    _build_anchored(
        slug="002-anchored-leaf-zero-singleton",
        description=(
            "tree_size=1, leaf_index=0. Empty audit_path - tree root IS "
            "the leaf hash. Exercises the singleton-tree edge case."
        ),
        tree_size=1,
        leaf_index=0,
    ),
    _build_pending(
        slug="003-pending-not-yet-anchored",
        description=(
            "status=pending, poll_url present, audit_path empty. The server "
            "has seen the entry but it is not yet in an STH (e.g. batched "
            "anchoring). Mirrors engine #125 G2 poll-hint semantics."
        ),
    ),
    _build_error_422(),
]


def main() -> int:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    fixture_names: list[str] = []

    for case in _CASES:
        path = FIXTURES_DIR / f"{case['name']}.json"
        path.write_text(
            json.dumps(case, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        fixture_names.append(path.name)
        print(f"  {case['name']}: {case['expected']['envelope_canonical_hash']}")

    manifest = {
        "spec_version": SPEC_VERSION,
        "scope": SCOPE,
        "protocol_id": PROTOCOL_ID,
        "schema_id": SCHEMA_ID,
        "reference_module": "seif_protocol_contract.inclusion_proof_v1",
        "accept_media_type": "application/vnd.seif.inclusion-proof.v1+json",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fixtures": sorted(fixture_names),
    }
    (CORPUS_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"\nWrote {len(fixture_names)} fixtures to {CORPUS_DIR}")
    # canonicalize_envelope sanity: re-canonicalizing must be idempotent.
    for case in _CASES:
        body = case["input_body"]
        assert canonicalize_envelope(body) == canonicalize_envelope(
            json.loads(json.dumps(body))
        )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
