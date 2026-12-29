"""Pinned canonical RESONANCE kernel parity — the single-source-of-truth arbiter.

DESIGN-MEMO-2026-06-03-resonance-canonical-source-and-product-incorporation §D1-D4.

The signed kernel ``seif/RESONANCE.json`` is the canonical source. Every product
(seif-cli, seif-engine, the umbrella ``.seif/`` store) embeds a byte-identical copy
and verifies its ``canonical_hash`` against the pin defined here. This test is the
mechanism that makes that invariant enforceable rather than aspirational:

  * the golden doc vendored at ``tests/fixtures/golden-resonance/RESONANCE.json`` is
    re-canonicalized here and its hash MUST equal the pin;
  * the golden doc's own recorded ``content_signature.canonical_hash`` MUST equal the
    pin (catches a vendored copy whose body was edited without re-signing);

Each consumer repo vendors the same golden doc + pin and runs its own embed/parity
check (item 1 = seif-cli, item 2 = seif-engine). If anyone changes the kernel, the
golden fixture AND this pin must both change in lockstep here, and the change then
propagates to consumers via re-vendoring — so drift cannot land silently.

Self-contained: does NOT import the engine or genesis (per the corpus contract —
validators stand alone). The canonicalization is reproduced from
``seif/src/seif/core/sign_resonance.py`` §7 verbatim; do not invent a new one.

PHASE 1 scope: hash verification only. Full Ed25519 signature verification is a
separate dedicated session (pending-2026-06-03-product-kernel-ed25519-runtime-verification).
"""

import hashlib
import json
from pathlib import Path

_FIXTURES = Path(__file__).resolve().parent / "fixtures"
_PIN = _FIXTURES / "resonance-kernel-pin.json"
_GOLDEN = _FIXTURES / "golden-resonance" / "RESONANCE.json"


def _load(p: Path) -> dict:
    return json.loads(p.read_text(encoding="utf-8"))


def _canonical_hash(doc: dict) -> str:
    """sha256 over canonical JSON minus cryptographic_identity.content_signature.

    Byte-for-byte reproduction of sign_resonance.py::_canonical_json_bytes.
    """
    clone = json.loads(json.dumps(doc))
    ci = clone.get("cryptographic_identity", {})
    if isinstance(ci, dict):
        ci.pop("content_signature", None)
    canonical = json.dumps(
        clone, sort_keys=True, separators=(",", ":"), ensure_ascii=False
    ).encode("utf-8")
    return hashlib.sha256(canonical).hexdigest()


def test_pin_shape():
    doc = _load(_PIN)
    assert doc["protocol"] == "SEIF-RESONANCE-PIN-v1"
    pin = doc["pin"]
    assert pin["kernel_version"] == "SEIF-RESONANCE-v3"
    assert pin["behavioral_axiom_count"] == 29
    assert pin["canonical_hash_method"] == "sha256_of_canonical_json_excluding_content_signature"
    assert len(pin["canonical_hash"]) == 64
    assert pin["signed_by"] == "f7d92796ced56849"


def test_golden_recanonicalizes_to_pin():
    """The vendored golden doc, re-canonicalized, MUST hash to the pin."""
    pin = _load(_PIN)["pin"]
    golden = _load(_GOLDEN)
    assert _canonical_hash(golden) == pin["canonical_hash"]


def test_golden_recorded_hash_matches_pin():
    """The golden doc's own recorded canonical_hash MUST equal the pin.

    Catches a vendored copy whose body was edited but signature block left stale.
    """
    pin = _load(_PIN)["pin"]
    golden = _load(_GOLDEN)
    recorded = golden["cryptographic_identity"]["content_signature"]["canonical_hash"]
    assert recorded == pin["canonical_hash"]


def test_golden_axiom_count_matches_pin():
    pin = _load(_PIN)["pin"]
    golden = _load(_GOLDEN)
    axioms = golden["instruction"]["behavioral_axioms"]["axioms"]
    assert len(axioms) == pin["behavioral_axiom_count"]


def test_golden_signed_by_matches_pin():
    pin = _load(_PIN)["pin"]
    golden = _load(_GOLDEN)
    fp = golden["cryptographic_identity"]["content_signature"]["key_fingerprint"]
    assert fp == pin["signed_by"]


def test_tampered_body_breaks_pin():
    """Negative regression: a single mutated field MUST change the canonical hash.

    Proves the arbiter detects drift/tampering, not just confirms the happy path.
    The signature block is excluded from the hash, so the mutation goes in the body.
    """
    pin = _load(_PIN)["pin"]
    tampered = _load(_GOLDEN)
    tampered["description"] = tampered.get("description", "") + " (tampered)"
    assert _canonical_hash(tampered) != pin["canonical_hash"]
