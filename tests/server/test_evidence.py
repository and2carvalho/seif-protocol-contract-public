"""Conformance tests for GET /v1/{user}/{workspace}/evidence/{evidence_id} — spec §4.2.

Covers the verify-side read path: the consumer of a `/v1/sign` evidence.
Includes the legacy-redirect behavior for the flat (pre-namespacing)
endpoint per spec §4.2.

Tests sign an artifact first (depends on /v1/sign working) and then read
it back. This couples the two endpoints intentionally — that's the
contract: sign must produce a URL that read can resolve.
"""

from __future__ import annotations

import re
import uuid

import pytest
from ..conftest import (
    assert_error_envelope,
    assert_quota_headers,
    assert_spec_version_header,
)

pytestmark = [pytest.mark.server, pytest.mark.needs_api_key]


def _sign_one(http, url, headers) -> dict:
    """Sign a single internal-classification artifact and return the response body."""
    body = {
        "artifact": {
            "kind": "diff",
            "content_type": "application/x-git-diff",
            "content": f"+ contract test {uuid.uuid4()}\n",
            "metadata": {"test_id": str(uuid.uuid4())},
        },
        "classification": "INTERNAL",
    }
    r = http.post(
        url("/v1/sign"),
        json=body,
        headers={**headers, "Content-Type": "application/json", "X-Seif-Idempotency-Key": str(uuid.uuid4())},
        timeout=10,
    )
    assert r.status_code == 201, f"sign setup failed: {r.status_code} {r.text}"
    return r.json()


def _parse_workspace_from_url(canonical_url: str) -> tuple[str, str, str]:
    """Extract (user, workspace, evidence_id) from canonical URL."""
    m = re.search(r"/([^/]+)/([^/]+)/v/(ev_[0-9a-f]{16})$", canonical_url)
    assert m, f"could not parse canonical URL: {canonical_url}"
    return m.group(1), m.group(2), m.group(3)


# ----------------------------- read ------------------------------------


class TestEvidenceRead:
    def test_read_returns_full_envelope(self, http, url, api_key_headers, require_server):
        signed = _sign_one(http, url, api_key_headers)
        user, workspace, evidence_id = _parse_workspace_from_url(signed["urls"]["canonical"])

        r = http.get(
            url(f"/v1/{user}/{workspace}/evidence/{evidence_id}"),
            headers=api_key_headers,
            timeout=10,
        )
        assert r.status_code == 200, f"expected 200, got {r.status_code}: {r.text}"
        data = r.json()

        # Per spec §4.2 envelope:
        assert data["evidence_id"] == evidence_id
        assert data["canonical_hash"] == signed["canonical_hash"]
        assert data["signature"] == signed["signature"]
        assert "public_key" in data
        pk = data["public_key"]
        assert pk["algorithm"] == "ed25519"
        assert pk["id"] == signed["public_key_id"]
        assert "key_pem" in pk and "BEGIN PUBLIC KEY" in pk["key_pem"]

        assert "artifact" in data
        a = data["artifact"]
        for f in ("kind", "content_type", "content_hash", "content_size_bytes"):
            assert f in a, f"artifact.{f} missing"

        assert data["workspace"]["user_slug"] == user
        assert data["workspace"]["workspace_slug"] == workspace
        assert "owner_id" in data["workspace"]

        assert data["classification"] == "INTERNAL"
        assert "log" in data

    def test_read_unknown_evidence_returns_404(
        self, http, url, api_key_headers, require_server
    ):
        # Need a valid namespace to query under
        signed = _sign_one(http, url, api_key_headers)
        user, workspace, _ = _parse_workspace_from_url(signed["urls"]["canonical"])

        r = http.get(
            url(f"/v1/{user}/{workspace}/evidence/ev_0000000000000000"),
            headers=api_key_headers,
            timeout=10,
        )
        assert r.status_code == 404
        assert_error_envelope(r.json(), expected_code="evidence_not_found")

    def test_read_includes_spec_version_and_quota_headers(
        self, http, url, api_key_headers, require_server
    ):
        signed = _sign_one(http, url, api_key_headers)
        user, workspace, evidence_id = _parse_workspace_from_url(signed["urls"]["canonical"])
        r = http.get(
            url(f"/v1/{user}/{workspace}/evidence/{evidence_id}"),
            headers=api_key_headers,
            timeout=10,
        )
        assert r.status_code == 200
        assert_spec_version_header(r.headers)
        assert_quota_headers(r.headers)


# ----------------------------- legacy redirect -------------------------


class TestEvidenceLegacyRedirect:
    def test_flat_endpoint_returns_307_or_inline_for_owner(
        self, http, url, api_key_headers, require_server
    ):
        """Per spec §4.2: flat endpoint returns 200 inline for the owner, or 307 redirect."""
        signed = _sign_one(http, url, api_key_headers)
        evidence_id = signed["evidence_id"]

        r = http.get(
            url(f"/v1/evidence/{evidence_id}"),
            headers=api_key_headers,
            allow_redirects=False,
            timeout=10,
        )
        # Spec allows either:
        #   (a) 200 with full envelope (owner-token short-circuit)
        #   (b) 307 with Location pointing at namespaced URL
        assert r.status_code in (200, 307), f"expected 200/307, got {r.status_code}"
        if r.status_code == 307:
            loc = r.headers.get("Location", "")
            assert re.search(r"/v1/[^/]+/[^/]+/evidence/ev_[0-9a-f]{16}$", loc), (
                f"307 Location must be namespaced URL, got: {loc}"
            )
        else:
            # 200 inline must include the same envelope as namespaced read
            data = r.json()
            assert data["evidence_id"] == evidence_id


# ----------------------------- auth and scoping ------------------------


class TestEvidenceAuth:
    def test_wrong_workspace_returns_404_or_403(
        self, http, url, api_key_headers, require_server
    ):
        signed = _sign_one(http, url, api_key_headers)
        _, _, evidence_id = _parse_workspace_from_url(signed["urls"]["canonical"])
        # Lookup under a workspace the token does not own
        r = http.get(
            url(f"/v1/someone-else/proj-x/evidence/{evidence_id}"),
            headers=api_key_headers,
            timeout=10,
        )
        # Spec §2.2: server may 404 (anti-enum) or 403 (explicit denial)
        assert r.status_code in (403, 404), f"expected 403/404, got {r.status_code}"

    def test_public_evidence_readable_without_auth(
        self, http, url, api_key_headers, session_headers, require_server
    ):
        """If a server allows PUBLIC sign from api_key (post first-public threshold),
        the evidence MUST be readable without auth per spec §4.2."""
        body = {
            "artifact": {
                "kind": "diff",
                "content_type": "text/plain",
                "content": f"public test {uuid.uuid4()}",
                "metadata": {},
            },
            "classification": "PUBLIC",
        }
        # Try with session token first (passes first-public gate)
        r = http.post(
            url("/v1/sign"),
            json=body,
            headers={**session_headers, "Content-Type": "application/json", "X-Seif-Idempotency-Key": str(uuid.uuid4())},
            timeout=10,
        )
        if r.status_code != 201:
            pytest.skip(
                f"could not produce PUBLIC sign (status {r.status_code}); needs_oauth fixture path"
            )
        signed = r.json()
        user, workspace, evidence_id = _parse_workspace_from_url(signed["urls"]["canonical"])

        # Read WITHOUT auth header
        r2 = http.get(
            url(f"/v1/{user}/{workspace}/evidence/{evidence_id}"),
            timeout=10,
        )
        assert r2.status_code == 200, f"public evidence must be readable unauthenticated; got {r2.status_code}"
        assert r2.json()["classification"] == "PUBLIC"
