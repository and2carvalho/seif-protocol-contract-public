"""Conformance tests for POST /v1/sign — spec §4.1.

The wedge endpoint. Covers:
  - Happy-path sign with API key
  - Idempotency (replay same key + body, replay same key + different body)
  - Request validation (missing fields, payload too large)
  - Auth (missing token, scope checks, classification gating)
  - Quota headers + 429 quota_exceeded
  - Namespaced response URLs (per amendment-002)

These tests target a running server and require:
  SEIF_CONTRACT_BASE_URL          (defaults to http://localhost:7331)
  SEIF_CONTRACT_API_KEY           (Bearer token with 'sign' scope)
  SEIF_CONTRACT_TEST_WORKSPACE    (defaults to whatever workspace owns the API key)
"""

from __future__ import annotations

import base64
import re
from typing import Any

import pytest
from ..conftest import (
    assert_error_envelope,
    assert_quota_headers,
    assert_spec_version_header,
)

pytestmark = [pytest.mark.server, pytest.mark.needs_api_key]


# ---------------------------- helpers ---------------------------------


def _diff_artifact(content: str = "+ hello\n- world\n") -> dict[str, Any]:
    return {
        "kind": "diff",
        "content_type": "application/x-git-diff",
        "content": content,
        "metadata": {"file": "example.txt", "test": True},
    }


def _post_sign(http, url, headers, body, idempotency_key=None):
    h = dict(headers)
    if idempotency_key is not None:
        h["X-Seif-Idempotency-Key"] = idempotency_key
    h["Content-Type"] = "application/json"
    return http.post(url("/v1/sign"), json=body, headers=h, timeout=10)


# ---------------------------- happy path ------------------------------


class TestSignHappyPath:
    def test_sign_returns_201_and_evidence_id(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        body = {
            "artifact": _diff_artifact(),
            "classification": "INTERNAL",
        }
        r = _post_sign(http, url, api_key_headers, body, idempotency_key)

        assert r.status_code == 201, f"expected 201, got {r.status_code}: {r.text}"
        data = r.json()

        # Required top-level keys per spec §4.1 response
        assert "evidence_id" in data and re.fullmatch(r"ev_[0-9a-f]{16}", data["evidence_id"]), (
            f"evidence_id format invalid: {data.get('evidence_id')!r}"
        )
        assert "canonical_hash" in data and re.fullmatch(r"[0-9a-f]{64}", data["canonical_hash"])
        assert "signature" in data and isinstance(data["signature"], str) and data["signature"]
        assert "public_key_id" in data and re.fullmatch(r"pk_[0-9a-f]{8}", data["public_key_id"])
        assert "signed_at" in data and "T" in data["signed_at"]

    def test_response_contains_namespaced_urls(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        body = {"artifact": _diff_artifact(), "classification": "INTERNAL"}
        r = _post_sign(http, url, api_key_headers, body, idempotency_key)
        assert r.status_code == 201
        data = r.json()

        urls = data.get("urls", {})
        assert "canonical" in urls, "urls.canonical missing (amendment-002 namespacing)"
        assert "short" in urls, "urls.short missing"
        assert "api_evidence" in urls, "urls.api_evidence missing"

        # Canonical URL must include {user}/{workspace}/v/{evidence_id} per amendment-002
        canonical = urls["canonical"]
        assert re.search(r"/[^/]+/[^/]+/v/ev_[0-9a-f]{16}$", canonical), (
            f"canonical URL not namespaced per amendment-002: {canonical}"
        )

        # Short URL is /v/{evidence_id}
        short = urls["short"]
        assert re.search(r"/v/ev_[0-9a-f]{16}$", short), f"short URL malformed: {short}"

    def test_response_contains_log_envelope(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        body = {"artifact": _diff_artifact(), "classification": "PUBLIC"}
        r = _post_sign(http, url, api_key_headers, body, idempotency_key)
        # PUBLIC sign may 403 if it's the workspace's first PUBLIC from api_key (spec §4.1).
        # If allowed, log envelope must be present.
        if r.status_code == 201:
            data = r.json()
            assert "log" in data, "log envelope missing"
            assert data["log"].get("status") in ("logged", "pending", "skipped"), (
                f"log.status invalid: {data['log'].get('status')!r}"
            )
        elif r.status_code == 403:
            assert_error_envelope(r.json(), expected_code="first_public_sign_requires_session")
        else:
            pytest.fail(f"unexpected status {r.status_code}: {r.text}")

    def test_response_contains_quota_envelope_and_headers(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        body = {"artifact": _diff_artifact(), "classification": "INTERNAL"}
        r = _post_sign(http, url, api_key_headers, body, idempotency_key)
        assert r.status_code == 201

        # Body quota object per spec §4.1
        quota = r.json().get("quota", {})
        for key in ("tier", "limit", "used", "reset_at"):
            assert key in quota, f"quota.{key} missing in response body"

        # Response headers per spec §2.6 (D7 enforce)
        assert_quota_headers(r.headers)
        assert_spec_version_header(r.headers)


# ---------------------------- idempotency -----------------------------


class TestSignIdempotency:
    def test_replay_same_key_same_body_returns_cached(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        body = {"artifact": _diff_artifact("replay-1"), "classification": "INTERNAL"}
        first = _post_sign(http, url, api_key_headers, body, idempotency_key)
        assert first.status_code == 201
        second = _post_sign(http, url, api_key_headers, body, idempotency_key)
        assert second.status_code in (200, 201), f"unexpected replay status {second.status_code}"
        # Spec §2.5: response carries X-Seif-Idempotent-Replay: true on cached return
        if second.status_code == 200:
            assert second.headers.get("X-Seif-Idempotent-Replay") == "true", (
                "replay should include X-Seif-Idempotent-Replay: true"
            )
        assert second.json()["evidence_id"] == first.json()["evidence_id"], (
            "replayed call must return same evidence_id"
        )

    def test_replay_same_key_different_body_returns_409(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        body1 = {"artifact": _diff_artifact("first"), "classification": "INTERNAL"}
        body2 = {"artifact": _diff_artifact("second"), "classification": "INTERNAL"}
        first = _post_sign(http, url, api_key_headers, body1, idempotency_key)
        assert first.status_code == 201
        second = _post_sign(http, url, api_key_headers, body2, idempotency_key)
        assert second.status_code == 409, f"expected 409, got {second.status_code}: {second.text}"
        assert_error_envelope(
            second.json(), expected_code="idempotency_key_replayed_with_different_body"
        )


# ---------------------------- validation ------------------------------


class TestSignValidation:
    def test_missing_artifact_returns_400(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        r = _post_sign(http, url, api_key_headers, {"classification": "INTERNAL"}, idempotency_key)
        assert r.status_code == 400
        err = assert_error_envelope(r.json())
        assert err["code"] in ("invalid_request", "schema_validation_failed")

    def test_invalid_classification_returns_400(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        body = {"artifact": _diff_artifact(), "classification": "ULTRA_SECRET_NOT_REAL"}
        r = _post_sign(http, url, api_key_headers, body, idempotency_key)
        assert r.status_code == 400
        assert_error_envelope(r.json())

    @pytest.mark.skip(reason="generates >1MiB payload; enable when test infra confirms server limit")
    def test_payload_too_large_returns_422(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        big = base64.b64encode(b"x" * (1024 * 1024 + 1)).decode()
        body = {
            "artifact": {
                "kind": "file",
                "content_type": "application/octet-stream",
                "content": big,
                "metadata": {},
            },
            "classification": "INTERNAL",
        }
        r = _post_sign(http, url, api_key_headers, body, idempotency_key)
        assert r.status_code == 422
        assert_error_envelope(r.json(), expected_code="payload_too_large")


# ---------------------------- auth ------------------------------------


class TestSignAuth:
    def test_missing_token_returns_401(self, http, url, idempotency_key, require_server):
        body = {"artifact": _diff_artifact(), "classification": "INTERNAL"}
        r = _post_sign(http, url, {}, body, idempotency_key)
        assert r.status_code == 401
        assert_error_envelope(r.json(), expected_code="auth_required")

    def test_invalid_token_returns_401(self, http, url, idempotency_key, require_server):
        body = {"artifact": _diff_artifact(), "classification": "INTERNAL"}
        headers = {"Authorization": "Bearer invalid-token-xxxx"}
        r = _post_sign(http, url, headers, body, idempotency_key)
        assert r.status_code == 401
        err = assert_error_envelope(r.json())
        assert err["code"] in ("auth_required", "token_expired", "token_revoked")

    def test_wrong_workspace_returns_403_or_404(
        self, http, url, api_key_headers, idempotency_key, require_server
    ):
        body = {
            "artifact": _diff_artifact(),
            "classification": "INTERNAL",
            "workspace_id": "ws_00000000-0000-0000-0000-000000000000",
        }
        r = _post_sign(http, url, api_key_headers, body, idempotency_key)
        # Spec §2.2: server may 404 (anti-enum) or 403 (explicit denial); both are conformant.
        assert r.status_code in (403, 404), f"expected 403/404, got {r.status_code}"
        if r.status_code == 403:
            assert_error_envelope(r.json(), expected_code="workspace_not_owned")
        else:
            assert_error_envelope(r.json())


# ---------------------------- quota -----------------------------------


class TestSignQuota:
    @pytest.mark.skip(reason="requires test workspace with quota exhausted; enable in CI fixture")
    def test_quota_exceeded_returns_429(
        self, http, url, api_key_headers, require_server
    ):
        body = {"artifact": _diff_artifact(), "classification": "INTERNAL"}
        r = _post_sign(http, url, api_key_headers, body)
        assert r.status_code == 429
        err = assert_error_envelope(r.json(), expected_code="quota_exceeded")
        for key in ("resource", "tier", "limit", "used", "reset_at", "upgrade_url"):
            assert key in err["details"], f"quota_exceeded details missing {key}"
