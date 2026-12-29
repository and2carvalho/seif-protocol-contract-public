"""SEIF-DAMPING-STATE-v1 — canonicalization + hash contract tests.

Mirrors the shape of ``test_coherence_report_v1.py`` but scoped to the
schema-only surface (this slice does NOT ship a JSON Schema validator or a
signed-corpus generator — those are follow-ups if the engine intake lands).

The shared fixture ``tests/fixtures/damping_state/sample_v1.json`` is also
read by the Go-side ``seif-cli/internal/damping/envelope_test.go`` parity
test via ``//go:embed`` — any change to the fixture body MUST be mirrored
into both repos in lockstep, and the stable-hash constant below must be
regenerated alongside.
"""
from __future__ import annotations

import json
from pathlib import Path

from seif_protocol_contract.damping_state_v1 import (
    PROTOCOL_ID,
    VOLATILE_KEYS,
    canonical_hash,
    canonicalize,
)

REPO_ROOT = Path(__file__).resolve().parent.parent
FIXTURE_PATH = REPO_ROOT / "tests" / "fixtures" / "damping_state" / "sample_v1.json"

# Pinned canonical hash of FIXTURE_PATH. Regenerate via::
#
#     python -c "import json; \
#       from seif_protocol_contract.damping_state_v1 import canonical_hash; \
#       print(canonical_hash(json.loads(open('tests/fixtures/damping_state/sample_v1.json').read())))"
#
# When this value changes, also update the matching constant in
# ``seif-cli/internal/damping/envelope_test.go`` (`fixtureSampleV1Hash`).
SAMPLE_V1_CANONICAL_HASH = (
    "5237a47863628bdef02697a42741ad4cb1af22fb339191511dc47a3c2f7b8069"
)


def _sample_body() -> dict:
    return json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))


def test_protocol_id_constant():
    assert PROTOCOL_ID == "SEIF-DAMPING-STATE-v1"


def test_canonicalize_excludes_volatile_keys():
    """Volatile keys must NOT appear in the canonical bytes."""
    body = _sample_body()
    body["_signature"] = "ed25519:fakesig"
    body["engine_signature"] = {"alg": "ed25519", "signature": "ZmFrZQ=="}
    body["transparency_log"] = {"entry_id": "ent-xyz"}

    canon = canonicalize(body)
    text = canon.decode("utf-8")
    for k in VOLATILE_KEYS:
        assert f'"{k}"' not in text, f"volatile key {k!r} leaked into canonical bytes"


def test_canonicalize_sorted_keys_no_whitespace():
    """Keys must be sorted at every depth; no whitespace; UTF-8 bytes."""
    body = {
        "z_last": 1,
        "a_first": 2,
        "nested": {"z": 3, "a": 4},
    }
    canon = canonicalize(body)
    assert isinstance(canon, bytes)
    text = canon.decode("utf-8")
    # No whitespace separators (compact form).
    assert " " not in text
    assert "\n" not in text
    # Keys appear in lexicographic order at top level and nested.
    assert text.index('"a_first"') < text.index('"nested"') < text.index('"z_last"')
    nested = text[text.index('"nested"'):]
    assert nested.index('"a"') < nested.index('"z"')


def test_canonical_hash_stable():
    """Fixture body hashes to the pinned known value (cross-language anchor)."""
    body = _sample_body()
    assert canonical_hash(body) == SAMPLE_V1_CANONICAL_HASH


def test_canonical_hash_volatile_key_invariance():
    """Mutating any volatile key MUST NOT change the canonical hash."""
    body = _sample_body()
    h0 = canonical_hash(body)
    tampered = dict(body)
    tampered["_signature"] = "ed25519:" + "f" * 128
    tampered["engine_signature"] = {
        "alg": "ed25519",
        "key_fingerprint": "f" * 64,
        "signature": "AAAA",
    }
    tampered["transparency_log"] = {"entry_id": "ent-mutated"}
    assert canonical_hash(tampered) == h0


def test_reference_body_shape_smoke():
    """A body matching the §3.5 reference shape canonicalizes + hashes cleanly."""
    body = {
        "protocol": PROTOCOL_ID,
        "session_id": "01HXYZ0000000000000000ABCD",
        "turn_index": 0,
        "generated_at": "2026-05-28T00:00:00+00:00",
        "embed_model": "nomic-embed-text",
        "K_centroid": 10,
        "s_t": 0.5,
        "d_t": 0.0,
        "c_t": 1.0,
        "gamma": 0.0,
        "trigger_decision": False,
        "zeta_squared_threshold": 0.375,
        "rag_retrieved_module_ids": [],
        "rag_token_cost": 0,
        "embed_token_cost": 0,
    }
    canon = canonicalize(body)
    assert canon  # non-empty
    h = canonical_hash(body)
    assert len(h) == 64
    assert all(c in "0123456789abcdef" for c in h)
