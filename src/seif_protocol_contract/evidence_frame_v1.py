"""Canonical bytes and Ed25519 verification for SEIF-EVIDENCE-v1."""

from __future__ import annotations

import base64
import hashlib
import json
from decimal import Decimal
from typing import Any

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

PROTOCOL_ID = "SEIF-EVIDENCE-v1"
MAX_SAFE_INTEGER = (1 << 53) - 1


def _jcs_float(value: float) -> str:
    if value == 0:
        return "0"
    # repr supplies the shortest round-trip digits. Apply ECMAScript's
    # fixed/scientific cutoffs and exponent spelling to those digits.
    digits = Decimal(repr(value))
    if 1e-6 <= abs(value) < 1e21:
        fixed = format(digits, "f")
        return fixed.rstrip("0").rstrip(".") if "." in fixed else fixed
    coefficient, exponent = format(digits, "e").split("e")
    if "." in coefficient:
        coefficient = coefficient.rstrip("0").rstrip(".")
    return f"{coefficient}e{int(exponent):+d}"


def validate_number(value: int | float) -> None:
    if not -MAX_SAFE_INTEGER <= value <= MAX_SAFE_INTEGER:
        raise ValueError("JSON number outside interoperable range")


def _jcs(value: Any) -> str:
    if value is None or isinstance(value, (bool, str)):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, int):
        validate_number(value)
        return str(value)
    if isinstance(value, float):
        validate_number(value)
        return _jcs_float(value)
    if isinstance(value, list):
        return "[" + ",".join(map(_jcs, value)) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda key: key.encode("utf-16-be"))
        return "{" + ",".join(_jcs(key) + ":" + _jcs(value[key]) for key in keys) + "}"
    raise TypeError(f"unsupported JSON type: {type(value).__name__}")


def canonical_json(value: Any) -> bytes:
    """RFC 8785 bytes for JSON in the interoperable number and Unicode domain."""
    return _jcs(value).encode("utf-8")


def canonical_preimage(evidence: dict[str, Any]) -> bytes:
    """The Evidence §1 preimage, shared with the Go nested frame layout."""
    content = evidence["content"]
    if evidence["content_encoding"] == "base64":
        content_bytes = base64.b64decode(content, validate=True)
    elif evidence["content_encoding"] == "utf-8":
        content_bytes = content.encode("utf-8")
    else:
        raise ValueError("unknown Evidence content encoding")
    metadata = evidence.get("metadata")
    if metadata is not None and not isinstance(metadata, dict):
        raise ValueError("Evidence metadata must be an object or null")
    return (
        f"{PROTOCOL_ID}\n"
        f"kind={evidence['kind']}\n"
        f"content_type={evidence['content_type']}\n"
        f"content_sha256={hashlib.sha256(content_bytes).hexdigest()}\n"
        f"classification={evidence['classification']}\n"
        f"workspace_id={evidence['workspace_id']}\n"
        "metadata="
    ).encode("utf-8") + canonical_json(metadata or {}) + b"\n"


def verify_frame(frame: dict[str, Any]) -> bytes:
    """Verify canonical hash, Ed25519 signature and Evidence ID. Trust is external."""
    if frame["protocol"] != PROTOCOL_ID:
        raise ValueError("unexpected Evidence protocol")
    digest = hashlib.sha256(canonical_preimage(frame["evidence"])).digest()
    if frame["canonical_hash"] != digest.hex():
        raise ValueError("canonical hash mismatch")
    key = Ed25519PublicKey.from_public_bytes(
        base64.b64decode(frame["signature_public_key"], validate=True)
    )
    key.verify(bytes.fromhex(frame["signature"]), digest)
    if frame["evidence_id"] != "ev_" + digest.hex()[:16]:
        raise ValueError("Evidence ID mismatch")
    return digest
