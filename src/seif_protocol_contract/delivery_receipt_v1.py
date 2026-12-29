"""Offline reference for the candidate SEIF-DELIVERY-RECEIPT-v1 profile.

Inputs are decoded JSON objects conforming to the candidate schemas. Use
`parse_json` at the wire boundary to reject duplicate names. The caller
supplies the pinned selector and any local derivation witnesses. No network
lookup, active label or key from the package can establish trust.
"""

from __future__ import annotations

import base64
import hashlib
import json
import re
from collections.abc import Callable, Collection, Mapping
from dataclasses import dataclass
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from . import evidence_frame_v1 as evidence
from . import inclusion_proof_v1 as inclusion

PROTOCOL_ID = "SEIF-DELIVERY-RECEIPT-v1"
PACKAGE_ID = "SEIF-DELIVERY-RECEIPT-PACKAGE-v1"
SELECTION_PROFILE = "build-selection/1"
JSON_PROFILE = "json-utf8-identity/1"
JSON_POINTER = "json-pointer-jcs/1"
UTF8_RANGE = "json-pointer-utf8-range/1"
_ENTRY_FIELDS = frozenset({
    "tenant_id", "entry_type", "api_version", "workspace_fingerprint",
    "classification_ceil", "primary_content_sha256", "body_storage", "body_ref",
    "client_nonce",
})
_INVALID_INPUT = (AttributeError, KeyError, TypeError, ValueError, OverflowError, RecursionError)

Selector = Callable[
    [dict[str, Any], dict[str, Any], dict[str, Any]],
    tuple[list[dict[str, Any]], list[dict[str, Any]]],
]
DerivePart = Callable[[dict[str, Any]], bytes | None]
MaterialIndex = dict[str, list[dict[str, Any]]]


@dataclass(frozen=True)
class Check:
    state: str
    reason: str


@dataclass(frozen=True)
class Verification:
    signature: Check
    selection: Check
    delivery: Check
    asset_bindings: Check
    inclusion: Check

    @property
    def exit_code(self) -> int:
        states = {
            self.signature.state, self.selection.state, self.delivery.state,
            self.asset_bindings.state, self.inclusion.state,
        }
        if "invalid" in states:
            return 1
        return 0 if states == {"verified"} else 2


def digest_bytes(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def digest_json(value: Any) -> str:
    return digest_bytes(evidence.canonical_json(value))


def parse_json(data: bytes | str) -> Any:
    def unique(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
        obj = dict(pairs)
        if len(obj) != len(pairs):
            raise ValueError("duplicate JSON property")
        return obj

    def reject_constant(token: str) -> None:
        raise ValueError(f"invalid JSON constant: {token}")

    def parse_integer(token: str) -> int:
        value = int(token)
        evidence.validate_number(value)
        return value

    def parse_binary64(token: str) -> int | float:
        value = float(token)
        evidence.validate_number(value)
        significand = token.lower().partition("e")[0]
        if value == 0 and significand.strip("-0."):
            raise ValueError("JSON number underflows to zero")
        return int(value) if value.is_integer() else value

    return json.loads(
        data.decode("utf-8") if isinstance(data, bytes) else data,
        object_pairs_hook=unique,
        parse_int=parse_integer,
        parse_float=parse_binary64,
        parse_constant=reject_constant,
    )


def _hex(value: str, size: int) -> bytes:
    if not re.fullmatch(rf"[0-9a-f]{{{2 * size}}}", value):
        raise ValueError("invalid hex")
    return bytes.fromhex(value)


def _entry_id(value: str) -> str:
    uuid = value.removeprefix("log_")
    if not re.fullmatch(r"[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}", uuid):
        raise ValueError("invalid log entry ID")
    return uuid


def log_entry_bytes(entry: dict[str, Any]) -> bytes:
    """Encode the complete seif-log canonical entry, including provenance if present."""
    fields = entry.keys()
    if not _ENTRY_FIELDS <= fields <= _ENTRY_FIELDS | {"provenance"}:
        raise ValueError("incomplete or unknown log entry fields")
    # seif-log uses the same sorted/compact UTF-8 JSON encoder as the proof
    # envelope. It has its own preimage and does not use the receipt JCS encoder.
    return inclusion.canonicalize_envelope(entry)


def _verify_inclusion(
    frame: dict[str, Any],
    attachment: dict[str, Any] | None,
    log_keys: Collection[bytes],
) -> Check:
    if attachment is None:
        return Check("unverified", "missing_proof")
    try:
        proof = attachment["proof"]
        if proof["protocol"] != inclusion.PROTOCOL_ID:
            return Check("invalid", "invalid_proof_protocol")
        entry = attachment["entry"]
        if entry["primary_content_sha256"] != digest_json(frame).removeprefix("sha256:"):
            return Check("invalid", "frame_digest_mismatch")
        if _entry_id(attachment["entry_id"]) != _entry_id(proof["entry_id"]):
            return Check("invalid", "entry_id_mismatch")
        entry_hash = hashlib.sha256(log_entry_bytes(entry)).digest()
        if proof["status"] == "pending":
            return Check("unverified", "pending")
        if proof["status"] != "anchored" or "poll_url" in proof:
            return Check("invalid", "invalid_proof_status")
        leaf_index, tree_size = proof["leaf_index"], proof["tree_size"]
        if type(leaf_index) is not int or type(tree_size) is not int or not 0 <= leaf_index < tree_size:
            return Check("invalid", "malformed_inclusion")
        path = proof["audit_path"]
        for step in path:
            _hex(step["sibling_hash"], 32)
        leaf = hashlib.sha256(b"\x00" + entry_hash).hexdigest()
        root = inclusion.reconstruct_tree_head_hash(leaf, leaf_index, path)
        sth = inclusion.canonical_sth_payload(tree_size, root, proof["tree_head_signed_at"])
        key = base64.b64decode(proof["tree_head_pubkey_b64"], validate=True)
        sig = base64.b64decode(proof["tree_head_signature"], validate=True)
        Ed25519PublicKey.from_public_bytes(key).verify(sig, sth)
    except InvalidSignature:
        return Check("invalid", "bad_tree_head_signature")
    except _INVALID_INPUT:
        return Check("invalid", "malformed_inclusion")
    if key not in log_keys:
        return Check("unverified", "untrusted_log_key")
    return Check("verified", "anchored")


def _core(frame: dict[str, Any]) -> dict[str, Any]:
    artifact = frame["evidence"]
    if (artifact["kind"], artifact["content_type"], artifact["content_encoding"]) != (
        "delivery_receipt", "application/json", "utf-8"
    ):
        raise ValueError("unexpected Evidence profile")
    core = parse_json(artifact["content"])
    if evidence.canonical_json(core) != artifact["content"].encode("utf-8"):
        raise ValueError("noncanonical receipt core")
    if (
        core["protocol"] != PROTOCOL_ID
        or core["workspace_id"] != artifact["workspace_id"]
        or artifact["classification"] not in ("PUBLIC", "INTERNAL", "CONFIDENTIAL")
    ):
        raise ValueError("invalid receipt identity")
    return core


def _verify_signature(
    frame: dict[str, Any],
    core: dict[str, Any],
    emitters: Mapping[tuple[str, str, str], Collection[bytes]],
) -> Check:
    try:
        _hex(frame["signature"], 64)
        evidence.verify_frame(frame)
        pub = base64.b64decode(frame["signature_public_key"], validate=True)
        scope = (core["workspace_id"], core["driver"], core["emitter_id"])
        if pub not in emitters.get(scope, ()):
            return Check("unverified", "unauthorized_emitter")
    except (InvalidSignature, *_INVALID_INPUT):
        return Check("invalid", "bad_evidence_signature")
    return Check("verified", "authorized_emitter")


def _verify_build(build: dict[str, Any], build_digest: str) -> MaterialIndex:
    manifest = build["manifest"]
    definition = manifest["definition"]
    if manifest["digest"] != build_digest or digest_json(definition) != build_digest:
        raise ValueError("Build definition mismatch")
    index: MaterialIndex = {}
    for row in definition["materials"]:
        index.setdefault(row["digest"], []).append(row)
    if build["materials"].keys() != index.keys():
        raise ValueError("Build material set mismatch")
    for material_digest, text in build["materials"].items():
        if digest_bytes(text.encode("utf-8")) != material_digest:
            raise ValueError("Build material bytes mismatch")
    return index


def _verify_selection(
    core: dict[str, Any],
    build: dict[str, Any] | None,
    index: MaterialIndex | None,
    inputs: dict[str, Any] | None,
    policy: dict[str, Any] | None,
    selectors: Mapping[str, Selector],
) -> Check:
    try:
        selection = core["selection"]
        if (
            selection["profile"] != SELECTION_PROFILE
            or selection["build_digest"] != core["build_digest"]
            or digest_json(selection) != core["selection_digest"]
        ):
            return Check("invalid", "selection_digest_mismatch")
        excluded = [decision["ref"] for decision in selection["excluded"]]
        refs = [decision["ref"] for decision in selection["materials"]] + excluded
        if len(refs) != len(set(refs)) or excluded != sorted(excluded, key=str.encode):
            return Check("invalid", "invalid_selection_occurrences")
        if build is None:
            return Check("unverified", "missing_build")
        if index is None:
            return Check("invalid", "build_integrity_failed")
        if inputs is None or policy is None:
            return Check("unverified", "missing_replay_inputs")
        if (
            selection["input_digest"] != digest_json(inputs)
            or selection["policy_digest"] != digest_json(policy)
        ):
            return Check("invalid", "replay_input_digest_mismatch")
        selector = selectors.get(selection["selector_version"])
        if selector is None:
            return Check("unverified", "unsupported_selector")
        materials, omissions = selector(build, inputs, policy)
        if (
            evidence.canonical_json([materials, omissions])
            != evidence.canonical_json([selection["materials"], selection["excluded"]])
            or any(row["material_digest"] not in index for row in materials + omissions)
        ):
            return Check("invalid", "selection_replay_mismatch")
    except _INVALID_INPUT:
        return Check("invalid", "malformed_selection")
    return Check("verified", "selection_replayed")


def _resolve_pointer(value: Any, pointer: str) -> Any:
    if not re.fullmatch(r"(?:/(?:[^/~]|~[01])*)*", pointer):
        raise ValueError("invalid JSON Pointer")
    if pointer:
        for token in pointer[1:].split("/"):
            token = token.replace("~1", "/").replace("~0", "~")
            if isinstance(value, list):
                if not re.fullmatch(r"0|[1-9][0-9]*", token) or int(token) >= len(value):
                    raise ValueError("invalid array index")
                value = value[int(token)]
            elif isinstance(value, dict):
                value = value[token]
            else:
                raise ValueError("JSON Pointer descends through a scalar")
    return value


def _extract(value: Any, part: dict[str, Any]) -> bytes:
    selector = part["selector"]
    target = _resolve_pointer(value, selector["pointer"])
    if part["extraction"] == JSON_POINTER:
        return evidence.canonical_json(target)
    encoded = target.encode("utf-8")
    start, end = selector["start"], selector["end"]
    if type(start) is not int or type(end) is not int or not 0 <= start <= end <= len(encoded):
        raise ValueError("invalid UTF-8 range")
    return encoded[start:end]


def _verify_delivery(delivery: dict[str, Any], payload: bytes | None) -> Check:
    try:
        if delivery["state"] == "unobserved":
            return Check("unverified", "unobserved")
        if delivery["state"] != "observed":
            return Check("invalid", "invalid_delivery_state")
        if payload is None:
            return Check("unverified", "missing_payload")
        if (
            len(payload) != delivery["byte_length"]
            or digest_bytes(payload) != delivery["payload_digest"]
        ):
            return Check("invalid", "payload_mismatch")
        if delivery["serialization_profile"] != JSON_PROFILE:
            return Check("unverified", "unsupported_serialization_profile")
        if delivery["media_type"] != "application/json":
            return Check("invalid", "invalid_delivery_media_type")
        value = parse_json(payload)
        evidence.canonical_json(value)  # Reject non-interoperable JSON across the body.
        parts = delivery["parts"]
        if len({part["ref"] for part in parts}) != len(parts):
            return Check("invalid", "duplicate_delivery_occurrence")
        unsupported = False
        for part in parts:
            if part["extraction"] not in (JSON_POINTER, UTF8_RANGE):
                unsupported = True
            elif digest_bytes(_extract(value, part)) != part["value_digest"]:
                return Check("invalid", "part_digest_mismatch")
        if unsupported:
            return Check("unverified", "unsupported_extraction")
    except _INVALID_INPUT:
        return Check("invalid", "malformed_delivery")
    return Check("verified", "payload_matched")


def _verify_assets(
    core: dict[str, Any],
    index: MaterialIndex | None,
    derive_part: DerivePart | None,
) -> Check:
    try:
        selected = {row["ref"]: row for row in core["selection"]["materials"]}
        parts = core["delivery"].get("parts", [])
        if index is None:
            return Check("unverified", "missing_verified_build")
        unknown_lineage = False
        missing_witness = False
        for row in selected.values():
            candidates = index.get(row["material_digest"], [])
            if not candidates:
                return Check("invalid", "selection_material_mismatch")
            if row.get("asset") not in [candidate.get("asset") for candidate in candidates]:
                return Check("invalid", "selection_asset_mismatch")
            unknown_lineage |= "asset" not in row
        for part in parts:
            mat_digest = part.get("material_digest")
            claimed = part.get("asset")
            if part["origin"] == "build":
                row = selected.get(part["ref"])
                if row is None or (mat_digest is not None and mat_digest != row["material_digest"]):
                    return Check("invalid", "delivery_material_mismatch")
                if claimed != row.get("asset"):
                    return Check("invalid", "delivery_asset_mismatch")
            elif part["ref"] in selected:
                return Check("invalid", "delivery_origin_mismatch")
            pins = [row["asset"] for row in index.get(mat_digest, []) if "asset" in row]
            if pins and claimed not in pins:
                return Check("invalid", "delivery_asset_mismatch")
            if claimed is not None:
                reproduced = derive_part(part) if derive_part is not None else None
                if reproduced is None:
                    missing_witness = True
                elif digest_bytes(reproduced) != part["value_digest"]:
                    return Check("invalid", "derivation_mismatch")
        if unknown_lineage:
            return Check("unverified", "asset_lineage_unknown")
        if missing_witness:
            return Check("unverified", "driver_declared")
    except _INVALID_INPUT:
        return Check("invalid", "malformed_asset_binding")
    return Check("verified", "asset_bindings_matched")


def verify_receipt(
    package: dict[str, Any],
    *,
    build: dict[str, Any] | None = None,
    inputs: dict[str, Any] | None = None,
    policy: dict[str, Any] | None = None,
    payload: bytes | None = None,
    emitters: Mapping[tuple[str, str, str], Collection[bytes]] | None = None,
    log_keys: Collection[bytes] = (),
    selectors: Mapping[str, Selector] | None = None,
    derive_part: DerivePart | None = None,
) -> Verification:
    """Return independent layer results, with invalid taking exit-code precedence.

    A selector returns all admitted decisions from the verified Build and
    fixed inputs/policy. A witness adapter independently verifies the claimed
    asset identity and returns the reproduced extraction bytes, or None
    when it lacks sufficient evidence.
    """
    skipped = Check("unverified", "missing_receipt_core")
    try:
        if package["protocol"] != PACKAGE_ID:
            raise ValueError("unexpected receipt package protocol")
        frame = package["frame"]
    except _INVALID_INPUT:
        return Verification(
            Check("invalid", "malformed_package"), skipped, skipped, skipped, skipped
        )

    log_check = _verify_inclusion(frame, package.get("inclusion"), log_keys)
    try:
        core = _core(frame)
    except _INVALID_INPUT:
        return Verification(
            Check("invalid", "malformed_core"), skipped, skipped, skipped, log_check
        )
    try:
        index = _verify_build(build, core["build_digest"]) if build is not None else None
    except _INVALID_INPUT:
        index = None
    return Verification(
        _verify_signature(frame, core, emitters or {}),
        _verify_selection(core, build, index, inputs, policy, selectors or {}),
        _verify_delivery(core.get("delivery", {}), payload),
        _verify_assets(core, index, derive_part),
        log_check,
    )
