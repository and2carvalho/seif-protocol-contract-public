"""SEIF-COHERENCE-REPORT-v1 - reference canonicalization + schema id.

Engine-mediated signed audit-coherence report. The engine builds + signs the
body, returns it from POST /v1/audit-coherence. This module is the contract
source of truth for:

  - canonical hashing rule (signature payload + log entry key)
  - JSON schema id
  - cross-language byte-equality test corpus

Spec: ``.seif/memos/DESIGN-MEMO-2026-05-26-signed-coherence-report-engine-spec.md``.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

PROTOCOL_ID = "SEIF-COHERENCE-REPORT-v1"

# Keys excluded from the canonical signed payload. The signature is computed
# over the body MINUS these keys, then attached as ``engine_signature``; the
# transparency-log entry is recorded AFTER signing (so the log entry id is
# also excluded). Matches seif_engine.audit.coherence_report.sign_body.
VOLATILE_KEYS = frozenset({"engine_signature", "transparency_log"})


def canonicalize(body: dict[str, Any]) -> bytes:
    """Canonical JSON bytes for ``body`` MINUS volatile keys.

    Rules: sorted keys at every depth, no whitespace, UTF-8. Matches
    ``seif_engine.audit.coherence_report.canonicalize`` applied to
    ``{k: v for k, v in body.items() if k not in VOLATILE_KEYS}``.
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
