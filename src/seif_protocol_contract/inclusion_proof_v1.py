"""SEIF-INCLUSION-PROOF-v1 - reference canonicalization + schema id.

Firm contract for the transparency-log inclusion-proof envelope. Source of
truth for Python + Go consumers (engine + cli, H2/H3 wave).

The envelope is returned by seif-log ``GET /v1/log/proof/{entry_id}`` when
the caller sends ``Accept: application/vnd.seif.inclusion-proof.v1+json``.
The default Accept continues to return the prior LogInclusionProof shape
until H2/H3 cut consumers over and a future cycle ratifies deprecation.

Two canonical-bytes routines:

  - ``canonicalize_envelope(body)``: the envelope bytes used for the
    cross-language byte-equality test corpus. Sorted keys, no whitespace,
    UTF-8. The ``tree_head_signature`` block is NOT a volatile key (unlike
    coherence_report_v1's engine_signature) - the signature here is over
    the STH payload, not the envelope, so the envelope is self-contained
    and stable.
  - ``canonical_sth_payload(tree_size, tree_head_hash_hex, signed_at)``:
    the exact bytes the log signed with Ed25519. Verifiers reconstruct the
    same bytes from envelope fields (after deriving ``tree_head_hash``
    from ``leaf_hash`` + ``audit_path`` + ``leaf_index``) and feed them to
    Ed25519 verify with ``tree_head_pubkey_b64``. This matches
    ``seif_log.api.log_signing.canonical_sth_payload`` byte-for-byte.

Spec: ``docs/schemas/SEIF-INCLUSION-PROOF-v1.json``.
Reconciliation: F1 deferral ``inclusion-proof field-name reconciliation``.
"""
from __future__ import annotations

import hashlib
import json
from typing import Any

PROTOCOL_ID = "SEIF-INCLUSION-PROOF-v1"
SCHEMA_ID = "https://seifprotocol.com/schemas/SEIF-INCLUSION-PROOF-v1.json"
ACCEPT_MEDIA_TYPE = "application/vnd.seif.inclusion-proof.v1+json"


def canonicalize_envelope(body: dict[str, Any]) -> bytes:
    """Canonical JSON bytes for the inclusion-proof envelope.

    Sorted keys at every depth, no whitespace, UTF-8 (matches the rule
    coherence_report_v1.canonicalize uses). All envelope fields are stable
    - there are no volatile keys to strip, because the signature here lives
    on the STH payload, not the envelope itself.
    """
    return json.dumps(
        body,
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def canonical_envelope_hash(body: dict[str, Any]) -> str:
    """sha256 hex digest of ``canonicalize_envelope(body)``."""
    return hashlib.sha256(canonicalize_envelope(body)).hexdigest()


def canonical_sth_payload(
    tree_size: int, tree_head_hash_hex: str, signed_at_rfc3339: str
) -> bytes:
    """Canonical JSON bytes of the STH fields the signature actually covers.

    Mirrors ``seif_log.api.log_signing.canonical_sth_payload`` byte-for-byte
    so any verifier in any language can rebuild the signed message from the
    envelope's fields and run Ed25519 verify against ``tree_head_pubkey_b64``.

    Caller must pass ``tree_head_hash_hex`` already lowercased hex and
    ``signed_at_rfc3339`` already in the trailing-Z UTC form
    (``2026-05-27T16:00:00Z``), which is what the log emits.
    """
    return json.dumps(
        {
            "tree_size": tree_size,
            "tree_head_hash": tree_head_hash_hex,
            "timestamp": signed_at_rfc3339,
        },
        sort_keys=True,
        separators=(",", ":"),
        ensure_ascii=False,
    ).encode("utf-8")


def reconstruct_tree_head_hash(
    leaf_hash_hex: str, leaf_index: int, audit_path: list[dict[str, str]]
) -> str:
    """Walk the RFC-6962 audit path bottom-up to rebuild the root hash.

    Honors the explicit ``side`` annotation - the envelope is self-describing
    so this routine does not need leaf_index to disambiguate L/R. ``leaf_index``
    is still validated against the side annotation (must match the bit-by-bit
    walk) and the caller passes it for that sanity check + parity with the
    legacy reconstructor.
    """
    h = bytes.fromhex(leaf_hash_hex)
    idx = leaf_index
    for step in audit_path:
        sib = bytes.fromhex(step["sibling_hash"])
        side = step["side"]
        bit_side = "L" if idx % 2 == 1 else "R"
        if side != bit_side:
            raise ValueError(
                f"audit_path side mismatch at level: leaf_index bit says "
                f"sibling on {bit_side!r}, envelope says {side!r}"
            )
        if side == "R":
            h = hashlib.sha256(b"\x01" + h + sib).digest()
        else:
            h = hashlib.sha256(b"\x01" + sib + h).digest()
        idx //= 2
    return h.hex()
