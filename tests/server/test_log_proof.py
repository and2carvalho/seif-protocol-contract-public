"""Conformance tests for GET /v1/log/proof/{entry_id} — spec §5.1 (D9-C).

Verifies the cache-backed CT-style inclusion proof endpoint. Includes a
proof-reconstruction test that asserts the audit path actually rebuilds
the tree_head_hash (catches off-by-one bugs in proof generation).
"""

from __future__ import annotations

import hashlib
import re
import uuid

import pytest
from ..conftest import assert_error_envelope, assert_spec_version_header

pytestmark = [pytest.mark.server, pytest.mark.needs_api_key]


def _sign_one(http, url, headers) -> dict:
    body = {
        "artifact": {
            "kind": "diff",
            "content_type": "text/plain",
            "content": f"log-proof test {uuid.uuid4()}",
            "metadata": {},
        },
        "classification": "INTERNAL",
    }
    r = http.post(
        url("/v1/sign"),
        json=body,
        headers={**headers, "Content-Type": "application/json", "X-Seif-Idempotency-Key": str(uuid.uuid4())},
        timeout=10,
    )
    assert r.status_code == 201, f"sign setup failed: {r.status_code}"
    return r.json()


def _hex(b: bytes) -> str:
    return b.hex()


def _from_hex(s: str) -> bytes:
    return bytes.fromhex(s)


def _rfc6962_hash_children(left: bytes, right: bytes) -> bytes:
    """RFC 6962 §2.1 inner-node hash: H(0x01 || left || right)."""
    return hashlib.sha256(b"\x01" + left + right).digest()


def _reconstruct_root(leaf_hash: str, audit_path: list[str], leaf_index: int) -> str:
    """Walk the audit path bottom-up. leaf_index determines whether each
    sibling is on the left or right (bit-by-bit)."""
    h = _from_hex(leaf_hash)
    idx = leaf_index
    for sibling_hex in audit_path:
        sib = _from_hex(sibling_hex)
        if idx % 2 == 0:
            h = _rfc6962_hash_children(h, sib)
        else:
            h = _rfc6962_hash_children(sib, h)
        idx //= 2
    return _hex(h)


# ----------------------------- read happy path -----------------------------


class TestLogProofRead:
    def test_proof_envelope_shape(self, http, url, api_key_headers, require_server):
        signed = _sign_one(http, url, api_key_headers)
        log = signed.get("log", {})
        if log.get("status") != "logged":
            pytest.skip(f"log status is {log.get('status')}; need 'logged' to fetch proof")
        entry_id = log["entry_id"]
        assert re.fullmatch(r"log_[0-9a-f-]{36}", entry_id), f"entry_id format invalid: {entry_id}"

        r = http.get(url(f"/v1/log/proof/{entry_id}"), headers=api_key_headers, timeout=10)
        assert r.status_code == 200, f"expected 200, got {r.status_code}: {r.text}"
        data = r.json()

        # Spec §5.1 envelope:
        for key in ("entry_id", "leaf_hash", "tree_size", "tree_head_hash", "audit_path", "signed_tree_head"):
            assert key in data, f"proof envelope missing {key!r}"

        assert data["entry_id"] == entry_id
        assert re.fullmatch(r"[0-9a-f]{64}", data["leaf_hash"]), "leaf_hash must be 64 hex chars"
        assert re.fullmatch(r"[0-9a-f]{64}", data["tree_head_hash"]), "tree_head_hash must be 64 hex chars"
        assert isinstance(data["tree_size"], int) and data["tree_size"] >= 1

        ap = data["audit_path"]
        assert isinstance(ap, list)
        for sib in ap:
            assert re.fullmatch(r"[0-9a-f]{64}", sib), f"audit_path sibling must be 64 hex: {sib}"

        sth = data["signed_tree_head"]
        for key in ("tree_size", "tree_head_hash", "timestamp", "signature"):
            assert key in sth, f"signed_tree_head missing {key!r}"
        assert sth["tree_size"] == data["tree_size"]
        assert sth["tree_head_hash"] == data["tree_head_hash"]

    def test_proof_audit_path_reconstructs_root(
        self, http, url, api_key_headers, require_server
    ):
        """Stronger conformance: the audit path must rebuild the root hash.
        This catches off-by-one and ordering bugs in proof generation.
        Requires the server to expose leaf_index (optional field per RFC 6962-style proofs)."""
        signed = _sign_one(http, url, api_key_headers)
        log = signed.get("log", {})
        if log.get("status") != "logged":
            pytest.skip(f"log status is {log.get('status')}; need 'logged' to fetch proof")
        entry_id = log["entry_id"]

        r = http.get(url(f"/v1/log/proof/{entry_id}"), headers=api_key_headers, timeout=10)
        assert r.status_code == 200
        data = r.json()

        leaf_index = data.get("leaf_index")
        if leaf_index is None:
            pytest.skip(
                "proof envelope omits leaf_index; reconstruction test requires it. "
                "(Spec may add it as required in a future revision — tracked as future TBD.)"
            )

        reconstructed = _reconstruct_root(data["leaf_hash"], data["audit_path"], leaf_index)
        assert reconstructed == data["tree_head_hash"], (
            f"audit path does not reconstruct tree root: "
            f"reconstructed={reconstructed} expected={data['tree_head_hash']}"
        )

    def test_proof_includes_spec_version_header(
        self, http, url, api_key_headers, require_server
    ):
        signed = _sign_one(http, url, api_key_headers)
        log = signed.get("log", {})
        if log.get("status") != "logged":
            pytest.skip(f"log status is {log.get('status')}; need 'logged'")
        r = http.get(
            url(f"/v1/log/proof/{log['entry_id']}"),
            headers=api_key_headers,
            timeout=10,
        )
        if r.status_code == 200:
            assert_spec_version_header(r.headers)


# ----------------------------- error paths ---------------------------------


class TestLogProofErrors:
    def test_unknown_entry_returns_404(self, http, url, api_key_headers, require_server):
        bogus = f"log_{uuid.uuid4()}"
        r = http.get(url(f"/v1/log/proof/{bogus}"), headers=api_key_headers, timeout=10)
        assert r.status_code == 404, f"expected 404, got {r.status_code}"
        err = assert_error_envelope(r.json())
        # Spec §2.4 doesn't enumerate a specific code for missing log entry; both
        # "not_found" and "log_entry_not_found" are accepted in v0. Future spec
        # revision should pick one (track in TBDs).
        assert err["code"] in ("not_found", "log_entry_not_found", "evidence_not_found")

    def test_malformed_entry_id_returns_400(
        self, http, url, api_key_headers, require_server
    ):
        r = http.get(
            url("/v1/log/proof/not-a-valid-log-id"),
            headers=api_key_headers,
            timeout=10,
        )
        # Server may 400 (validation) or 404 (treat as missing); both conformant in v0.
        assert r.status_code in (400, 404)
        assert_error_envelope(r.json())
