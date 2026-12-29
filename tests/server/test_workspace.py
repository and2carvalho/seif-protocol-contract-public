"""Conformance tests for workspace endpoints — spec §7 (amendment-002).

Covers POST /v1/workspaces (create), GET /v1/{user}/{workspace} (read),
slug uniqueness scoping (per-user, not global), reserved-slug rejection.

Workspace mutation (DELETE/PATCH) is out of v0 first-pass per spec §7.3.
"""

from __future__ import annotations

import os
import re
import uuid

import pytest
from ..conftest import (
    assert_error_envelope,
    assert_quota_headers,
    assert_spec_version_header,
)

pytestmark = [pytest.mark.server, pytest.mark.needs_oauth]


# Reserved global slugs per spec §3.1 (cannot be used as workspace_slug either).
RESERVED_SLUGS = ["account", "log", "v", "api", "verify", "admin", "support"]


def _unique_slug(prefix: str = "ws-test") -> str:
    return f"{prefix}-{os.urandom(3).hex()}"


# ----------------------------- create --------------------------------------


class TestWorkspaceCreate:
    def test_create_returns_201_and_namespaced_urls(
        self, http, url, session_headers, require_server
    ):
        slug = _unique_slug()
        body = {
            "workspace_slug": slug,
            "display_name": "Contract Test Workspace",
            "visibility": "private",
        }
        r = http.post(
            url("/v1/workspaces"),
            json=body,
            headers={**session_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        assert r.status_code == 201, f"expected 201, got {r.status_code}: {r.text}"
        data = r.json()

        assert re.fullmatch(r"ws_[0-9a-f-]{36}", data["workspace_id"])
        assert data["workspace_slug"] == slug
        assert data["display_name"] == body["display_name"]
        assert data["visibility"] == "private"
        assert "user_slug" in data and data["user_slug"]
        assert re.fullmatch(r"u_[0-9a-f-]{36}", data["owner_id"])

        urls = data.get("urls", {})
        assert "home" in urls and slug in urls["home"]
        assert "api" in urls and slug in urls["api"]
        # Amendment-002: URLs are namespaced with {user}/{workspace}
        assert f"/{data['user_slug']}/{slug}" in urls["home"]
        assert f"/v1/{data['user_slug']}/{slug}" in urls["api"]

    def test_duplicate_slug_same_user_returns_409(
        self, http, url, session_headers, require_server
    ):
        slug = _unique_slug()
        body = {"workspace_slug": slug, "display_name": "First", "visibility": "private"}
        r1 = http.post(
            url("/v1/workspaces"),
            json=body,
            headers={**session_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        assert r1.status_code == 201
        r2 = http.post(
            url("/v1/workspaces"),
            json=body,
            headers={**session_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        assert r2.status_code == 409, f"expected 409, got {r2.status_code}"
        err = assert_error_envelope(r2.json())
        assert err["code"] in ("workspace_slug_taken", "conflict")

    @pytest.mark.parametrize("slug", RESERVED_SLUGS)
    def test_reserved_slug_rejected(self, http, url, session_headers, require_server, slug):
        body = {"workspace_slug": slug, "display_name": "should fail", "visibility": "private"}
        r = http.post(
            url("/v1/workspaces"),
            json=body,
            headers={**session_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        # Spec §3.1 + §7.1: reserved global slugs rejected for workspace too
        assert r.status_code in (400, 409), f"expected 400/409, got {r.status_code} for slug={slug!r}"
        assert_error_envelope(r.json())

    def test_create_without_auth_returns_401(self, http, url, require_server):
        body = {"workspace_slug": _unique_slug(), "display_name": "x", "visibility": "private"}
        r = http.post(url("/v1/workspaces"), json=body, timeout=10)
        assert r.status_code == 401
        assert_error_envelope(r.json(), expected_code="auth_required")

    def test_invalid_visibility_returns_400(
        self, http, url, session_headers, require_server
    ):
        body = {
            "workspace_slug": _unique_slug(),
            "display_name": "x",
            "visibility": "INVALID_VISIBILITY_KIND",
        }
        r = http.post(
            url("/v1/workspaces"),
            json=body,
            headers={**session_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        assert r.status_code == 400
        assert_error_envelope(r.json())


# ----------------------------- read ----------------------------------------


class TestWorkspaceRead:
    def test_read_owned_workspace_returns_metadata(
        self, http, url, session_headers, require_server
    ):
        slug = _unique_slug()
        create = http.post(
            url("/v1/workspaces"),
            json={"workspace_slug": slug, "display_name": "Read Test", "visibility": "private"},
            headers={**session_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        assert create.status_code == 201
        user = create.json()["user_slug"]

        r = http.get(url(f"/v1/{user}/{slug}"), headers=session_headers, timeout=10)
        assert r.status_code == 200, f"expected 200, got {r.status_code}"
        data = r.json()
        assert data["workspace_slug"] == slug
        assert data["display_name"] == "Read Test"
        assert data["visibility"] == "private"
        assert_quota_headers(r.headers)
        assert_spec_version_header(r.headers)

    def test_read_private_workspace_without_auth_returns_404_or_403(
        self, http, url, session_headers, require_server
    ):
        slug = _unique_slug()
        create = http.post(
            url("/v1/workspaces"),
            json={"workspace_slug": slug, "display_name": "Private", "visibility": "private"},
            headers={**session_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        assert create.status_code == 201
        user = create.json()["user_slug"]

        r = http.get(url(f"/v1/{user}/{slug}"), timeout=10)
        # Spec §2.2 anti-enum: 404 preferred; 403 acceptable
        assert r.status_code in (403, 404)

    def test_read_public_workspace_without_auth_returns_200(
        self, http, url, session_headers, require_server
    ):
        slug = _unique_slug()
        create = http.post(
            url("/v1/workspaces"),
            json={"workspace_slug": slug, "display_name": "Public", "visibility": "public"},
            headers={**session_headers, "Content-Type": "application/json"},
            timeout=10,
        )
        assert create.status_code == 201
        user = create.json()["user_slug"]

        r = http.get(url(f"/v1/{user}/{slug}"), timeout=10)
        assert r.status_code == 200, f"public workspace must be readable unauthenticated; got {r.status_code}"
        assert r.json()["visibility"] == "public"

    def test_read_unknown_workspace_returns_404(
        self, http, url, session_headers, require_server
    ):
        r = http.get(
            url(f"/v1/some-user/ws-{uuid.uuid4().hex[:8]}"),
            headers=session_headers,
            timeout=10,
        )
        assert r.status_code == 404
        err = assert_error_envelope(r.json())
        assert err["code"] in ("workspace_not_found", "not_found", "user_not_found")
