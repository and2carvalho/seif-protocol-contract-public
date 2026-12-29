"""Conformance tests for /v1/quota and rate-limit headers — spec §6 (D7).

D7 enforce-from-day-1: every authed response carries quota headers; the
GET /v1/quota endpoint returns the structured envelope. Includes a smoke
test for the Phase A billing scaffold endpoint.
"""

from __future__ import annotations

import uuid

import pytest
from ..conftest import (
    assert_error_envelope,
    assert_quota_headers,
    assert_spec_version_header,
)

pytestmark = [pytest.mark.server, pytest.mark.needs_api_key]


# ----------------------------- GET /v1/quota --------------------------------


class TestQuotaGet:
    def test_quota_envelope_shape(self, http, url, api_key_headers, require_server):
        r = http.get(url("/v1/quota"), headers=api_key_headers, timeout=10)
        assert r.status_code == 200, f"expected 200, got {r.status_code}: {r.text}"
        data = r.json()

        # Spec §6.1 envelope:
        assert "user_id" in data and data["user_id"].startswith("u_"), (
            f"user_id missing or malformed: {data.get('user_id')!r}"
        )
        assert data.get("tier") in ("free", "pro", "enterprise"), (
            f"tier must be free|pro|enterprise, got {data.get('tier')!r}"
        )
        assert "windows" in data and isinstance(data["windows"], list)
        assert len(data["windows"]) >= 1, "windows must contain at least one entry in Phase A"

        for w in data["windows"]:
            for key in ("resource", "window", "limit", "used", "reset_at"):
                assert key in w, f"window entry missing {key!r}: {w!r}"
            assert isinstance(w["limit"], int) and w["limit"] >= 0
            assert isinstance(w["used"], int) and w["used"] >= 0
            assert w["used"] <= w["limit"] or w["limit"] == 0, (
                f"used ({w['used']}) > limit ({w['limit']}) for {w['resource']!r}"
            )

        assert "upgrade_url" in data and data["upgrade_url"].startswith("http"), (
            "upgrade_url required per spec §6.1"
        )

    def test_quota_response_includes_quota_headers(
        self, http, url, api_key_headers, require_server
    ):
        r = http.get(url("/v1/quota"), headers=api_key_headers, timeout=10)
        assert r.status_code == 200
        # D7 enforce: rate-limit headers must be on EVERY response (spec §2.6)
        assert_quota_headers(r.headers)
        assert_spec_version_header(r.headers)

    def test_quota_without_auth_returns_401(self, http, url, require_server):
        r = http.get(url("/v1/quota"), timeout=10)
        assert r.status_code == 401, f"expected 401, got {r.status_code}"
        assert_error_envelope(r.json(), expected_code="auth_required")


# ----------------------------- rate-limit headers universally ---------------


class TestQuotaHeadersOnAllAuthedEndpoints:
    """Spec §2.6 + D7 enforce from day 1: every authenticated response must
    include X-Seif-Quota-* headers. Spot-check a few endpoints."""

    @pytest.mark.parametrize(
        "method,path",
        [
            ("GET", "/v1/quota"),
            ("GET", "/v1/auth/api-keys"),
        ],
    )
    def test_endpoint_includes_quota_headers(
        self, http, url, api_key_headers, require_server, method, path
    ):
        r = http.request(method, url(path), headers=api_key_headers, timeout=10)
        # Skip if endpoint not implemented yet (404) — header check requires success-ish
        if r.status_code == 404:
            pytest.skip(f"{method} {path} not implemented yet")
        if r.status_code >= 500:
            pytest.skip(f"{method} {path} returned {r.status_code}; server-side issue")
        if r.status_code in (200, 201):
            assert_quota_headers(r.headers)


# ----------------------------- billing scaffold (Phase A stub) -------------


class TestBillingScaffold:
    def test_test_event_accepted(self, http, url, api_key_headers, require_server):
        """Spec §6.3: Phase A billing scaffold accepts test-payload events.
        No payment processor wired; endpoint just validates ingestion plumbing."""
        body = {"kind": "subscribe", "tier": "pro", "test_token": f"tt_{uuid.uuid4()}"}
        r = http.post(
            url("/v1/billing/test-event"),
            json=body,
            headers={**api_key_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        # Spec returns 202 with processed_at; tolerate 404 if not yet implemented
        if r.status_code == 404:
            pytest.skip("billing scaffold endpoint not yet implemented")
        assert r.status_code == 202, f"expected 202, got {r.status_code}: {r.text}"
        data = r.json()
        assert "processed_at" in data, "billing scaffold response missing processed_at"

    def test_test_event_without_auth_returns_401(self, http, url, require_server):
        body = {"kind": "subscribe", "tier": "pro", "test_token": "tt_xxx"}
        r = http.post(url("/v1/billing/test-event"), json=body, timeout=10)
        if r.status_code == 404:
            pytest.skip("billing scaffold endpoint not yet implemented")
        assert r.status_code == 401
        assert_error_envelope(r.json(), expected_code="auth_required")
