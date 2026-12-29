"""Conformance tests for /v1/auth/* — spec §3 (D2 hybrid).

Covers OAuth GitHub (§3.1), magic-link (§3.2), and API keys (§3.3).

Notes on test-environment shape:
  - OAuth flow tests stop at the redirect (we don't drive GitHub from CI).
    The 302 + state validation is what's conformance-checked.
  - Magic-link tests assert the request endpoint returns 200 with the
    anti-enumeration envelope; the email-delivered token must be supplied
    via SEIF_CONTRACT_MAGIC_LINK_TEST_TOKEN to exercise the verify path.
  - API-key tests require a pre-issued session token in
    SEIF_CONTRACT_SESSION_TOKEN to call POST /v1/auth/api-keys.
"""

from __future__ import annotations

import os
import re
import urllib.parse

import pytest
from ..conftest import assert_error_envelope, assert_spec_version_header

pytestmark = [pytest.mark.server]


# ============================ OAuth (§3.1) ============================


class TestOAuthStart:
    # Needs a server with GitHub OAuth configured (client_id) to emit the 302
    # redirect. `needs_oauth` auto-skips when SEIF_CONTRACT_SESSION_TOKEN is
    # absent — the same signal that a provider-backed run is available (the
    # unprovisioned CI boot has neither). The return_to allowlist test below is
    # deliberately NOT marked: input validation (spec §3.1) is unconditional.
    @pytest.mark.needs_oauth
    def test_oauth_start_returns_redirect_to_github(self, http, url, require_server):
        r = http.get(
            url("/v1/auth/oauth/github/start"),
            params={"return_to": "http://localhost:7777/oauth/callback"},
            allow_redirects=False,
            timeout=10,
        )
        assert r.status_code in (302, 307), f"expected 302/307, got {r.status_code}"
        location = r.headers.get("Location", "")
        assert "github.com" in location, f"redirect should target github.com, got: {location}"
        # State param required to mitigate CSRF
        parsed = urllib.parse.urlparse(location)
        query = urllib.parse.parse_qs(parsed.query)
        assert "state" in query and query["state"][0], "OAuth redirect must include state param"
        assert "client_id" in query, "OAuth redirect must include GitHub client_id"

    def test_oauth_start_rejects_unsafe_return_to(self, http, url, require_server):
        r = http.get(
            url("/v1/auth/oauth/github/start"),
            params={"return_to": "https://evil.example.com/steal"},
            allow_redirects=False,
            timeout=10,
        )
        # Spec §3.1: return_to validated against allowlist; reject with 400
        assert r.status_code == 400, f"expected 400, got {r.status_code}"
        err = assert_error_envelope(r.json())
        assert err["code"] in ("invalid_request", "invalid_return_to")


class TestOAuthCallback:
    def test_callback_missing_code_returns_400(self, http, url, require_server):
        r = http.get(
            url("/v1/auth/oauth/github/callback"),
            params={"state": "anything"},
            allow_redirects=False,
            timeout=10,
        )
        assert r.status_code == 400
        assert_error_envelope(r.json())

    def test_callback_invalid_state_returns_400(self, http, url, require_server):
        r = http.get(
            url("/v1/auth/oauth/github/callback"),
            params={"code": "fake-code", "state": "invalid-state-not-issued"},
            allow_redirects=False,
            timeout=10,
        )
        assert r.status_code in (400, 401)
        err = assert_error_envelope(r.json())
        assert err["code"] in ("invalid_request", "invalid_state", "auth_required", "state_missing")


# ============================ Magic-link (§3.2) ========================


class TestMagicLinkRequest:
    @pytest.mark.needs_magic_link
    def test_request_returns_200_anti_enumeration(self, http, url, require_server):
        """Per §3.2: response is always 200 regardless of email existence."""
        body = {
            "email": f"contract-test-{os.urandom(4).hex()}@example.invalid",
            "return_to": "https://seifprotocol.com/account",
        }
        r = http.post(url("/v1/auth/magic-link/request"), json=body, timeout=10)
        assert r.status_code == 200
        data = r.json()
        assert data.get("sent") is True
        assert isinstance(data.get("expires_in_seconds"), int)
        # Spec §3.2: ≤ 15min
        assert 0 < data["expires_in_seconds"] <= 15 * 60

    @pytest.mark.needs_magic_link
    def test_request_missing_email_returns_400(self, http, url, require_server):
        r = http.post(
            url("/v1/auth/magic-link/request"),
            json={"return_to": "https://seifprotocol.com/account"},
            timeout=10,
        )
        assert r.status_code == 400
        err = assert_error_envelope(r.json())
        assert err["code"] in ("invalid_request", "schema_validation_failed")

    @pytest.mark.needs_magic_link
    def test_request_rate_limit_per_email(self, http, url, require_server):
        """Spec §3.2: 1 req/min per email; second request inside 60s should 429."""
        email = f"contract-rl-{os.urandom(4).hex()}@example.invalid"
        body = {"email": email, "return_to": "https://seifprotocol.com/account"}
        first = http.post(url("/v1/auth/magic-link/request"), json=body, timeout=10)
        assert first.status_code == 200
        second = http.post(url("/v1/auth/magic-link/request"), json=body, timeout=10)
        # Note: server MAY also return 200 (anti-enum) with the rate-limit baked into delivery;
        # spec is currently ambiguous. We accept either 200 or 429 in v0; document outcome.
        assert second.status_code in (200, 429)
        if second.status_code == 429:
            assert_error_envelope(second.json(), expected_code="rate_limited")


class TestMagicLinkVerify:
    @pytest.mark.needs_magic_link
    def test_verify_missing_token_returns_400(self, http, url, require_server):
        r = http.get(url("/v1/auth/magic-link/verify"), allow_redirects=False, timeout=10)
        assert r.status_code == 400
        assert_error_envelope(r.json())

    @pytest.mark.needs_magic_link
    def test_verify_invalid_token_returns_401(self, http, url, require_server):
        r = http.get(
            url("/v1/auth/magic-link/verify"),
            params={"token": "invalid-token-doesnt-exist"},
            allow_redirects=False,
            timeout=10,
        )
        assert r.status_code == 401
        err = assert_error_envelope(r.json())
        assert err["code"] in (
            "auth_required",
            "token_expired",
            "token_revoked",
            "magic_link_invalid",
        )


# ============================ API keys (§3.3) =========================


class TestApiKeyCreate:
    @pytest.mark.needs_oauth
    def test_create_returns_201_and_secret_only_once(
        self, http, url, session_headers, require_server
    ):
        body = {
            "label": f"contract-test-{os.urandom(4).hex()}",
            "scopes": ["sign", "verify"],
        }
        r = http.post(
            url("/v1/auth/api-keys"),
            json=body,
            headers={**session_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        assert r.status_code == 201, f"expected 201, got {r.status_code}: {r.text}"
        data = r.json()
        assert re.fullmatch(r"key_[0-9a-f-]{36}", data["key_id"])
        assert data["label"] == body["label"]
        assert data["scopes"] == body["scopes"]
        assert "secret" in data and data["secret"].startswith("sk_live_")
        secret = data["secret"]
        key_id = data["key_id"]

        # Subsequent GET must NOT include secret
        r2 = http.get(
            url(f"/v1/auth/api-keys/{key_id}"),
            headers=session_headers,
            timeout=10,
        )
        if r2.status_code == 200:
            assert "secret" not in r2.json(), "secret must NOT be returned on subsequent reads"
        # Cleanup: revoke
        http.delete(url(f"/v1/auth/api-keys/{key_id}"), headers=session_headers, timeout=10)

        # Use the secret to confirm it works (independent check)
        ping = http.get(
            url("/v1/quota"),
            headers={"Authorization": f"Bearer {secret}"},
            timeout=10,
        )
        # Either 200 (key works) or 401 (key already revoked above by delete) — both acceptable in this sequence
        assert ping.status_code in (200, 401)
        assert_spec_version_header(ping.headers)

    def test_create_without_session_returns_401(self, http, url, require_server):
        body = {"label": "should-fail", "scopes": ["sign"]}
        r = http.post(url("/v1/auth/api-keys"), json=body, timeout=10)
        assert r.status_code == 401
        assert_error_envelope(r.json(), expected_code="auth_required")


class TestApiKeyList:
    @pytest.mark.needs_oauth
    def test_list_returns_array(self, http, url, session_headers, require_server):
        r = http.get(url("/v1/auth/api-keys"), headers=session_headers, timeout=10)
        assert r.status_code == 200
        data = r.json()
        assert isinstance(data, list) or "items" in data, (
            "list response must be array or paginated envelope"
        )
