"""A signed pending retains its identity across volatile lifecycle updates."""

import base64
import json
from pathlib import Path

import pytest

from seif_protocol_contract.envelope_v1 import calculate_envelope_fingerprint


def test_signed_pending_consumption_vector():
    ed25519 = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.ed25519")
    vector = json.loads(
        (Path(__file__).resolve().parents[1] / "corpus/053-pending-lifecycle-signature.json")
        .read_text(encoding="utf-8")
    )
    key = ed25519.Ed25519PublicKey.from_public_bytes(base64.b64decode(vector["public_key_b64"]))
    for field in ("frontmatter_before", "frontmatter_after"):
        digest = calculate_envelope_fingerprint(vector[field], vector["body"])
        assert digest == vector["canonical_hash"]
        key.verify(bytes.fromhex(vector["signature_hex"]), bytes.fromhex(digest))
