"""SEIF-DAMPING-STATE-v1 — phi-damping per-turn state envelope.

Engine-emitted per-turn record of the φ-damping signals (s_t, d_t, c_t, γ_t)
that govern the damped RAG-trigger predicate. The engine is the SOLE writer
of these envelopes (phi-damping memo §3.4); this module is the contract
source of truth for:

  - canonical hashing rule
  - JSON schema id (string id only — definitive in v1 per `c20-decision-2026-12-28-sweep-lote-2` #12)
  - cross-language byte-equality test corpus

Spec: ``.seif/memos/DESIGN-MEMO-2026-05-28-phi-damping-maas-wrapper-go.md``
      §§3.5, 11.3. Memo is DRAFT v2 as of 2026-05-28; owner authorized this
      schema to land in parallel with §10 ratification.

Reference body shape (verbatim from phi-damping memo §3.5)::

    ---
    protocol: SEIF-DAMPING-STATE-v1
    session_id: <ulid>
    turn_index: <int>
    generated_at: <ISO8601>
    embed_model: nomic-embed-text          # or resolve_embed_model()
    K_centroid: 10
    ---
    {
      "s_t": 0.71,
      "d_t": 0.18,
      "c_t": 0.85,
      "gamma": 0.18,
      "trigger_decision": true,
      "zeta_squared_threshold": 0.375,
      "rag_retrieved_module_ids": [...],
      "rag_token_cost": 1872,
      "embed_token_cost": 87,
      "_signature": "..."
    }

Cross-language parity: ``seif-cli/internal/damping/envelope.go`` mirrors this
canonicalization byte-for-byte. The shared fixture lives at
``tests/fixtures/damping_state/sample_v1.json`` and is vendored into the Go
test via ``//go:embed`` — updates require regenerating both sides.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

PROTOCOL_ID = "SEIF-DAMPING-STATE-v1"

# Keys excluded from the canonical signed payload — same pattern as
# coherence_report_v1: signature attaches AFTER canonicalization; log entry id
# is recorded AFTER signing.
VOLATILE_KEYS = frozenset({"_signature", "engine_signature", "transparency_log"})


def canonicalize(body: dict[str, Any]) -> bytes:
    """Canonical JSON bytes for ``body`` MINUS volatile keys.

    Rules: sorted keys at every depth, no whitespace, UTF-8. Identical to
    ``coherence_report_v1.canonicalize`` applied to the same volatile-filtered
    payload — Go-side mirror in ``seif-cli/internal/damping/envelope.go``
    must produce the same bytes.
    """
    payload = {k: v for k, v in body.items() if k not in VOLATILE_KEYS}
    return json.dumps(
        payload,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def canonical_hash(body: dict[str, Any]) -> str:
    """sha256 hex digest of ``canonicalize(body)``."""
    return hashlib.sha256(canonicalize(body)).hexdigest()
