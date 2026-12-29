"""Shared pytest fixtures for SEIF protocol conformance tests.

Configuration via environment variables:

  SEIF_CONTRACT_BASE_URL       (default: http://localhost:7331)
      Base URL of the API to test (e.g. https://api.seifprotocol.com or
      http://localhost:7331). All /v1/* endpoints are appended.

  SEIF_CONTRACT_API_KEY        (default: unset → API-key tests skipped)
      Bearer token issued via /v1/auth/api-keys for a test workspace.

  SEIF_CONTRACT_SESSION_TOKEN  (default: unset → OAuth tests skipped)
      Bearer token from a completed OAuth flow for a test user.

  SEIF_CONTRACT_TEST_WORKSPACE (default: unset → derived from API-key scope)
      Workspace slug ({user}/{workspace}) used for namespaced URL tests.

  SEIF_CONTRACT_REQUEST_TIMEOUT (default: 10)
      Per-request timeout in seconds.

  SEIF_CONTRACT_SKIP_MAGIC_LINK (default: 0)
      Set to 1 to skip magic-link tests (e.g. when email infra is offline).

Tests marked `@pytest.mark.server` require BASE_URL to point at a reachable
server; other marks (`needs_oauth`, `needs_api_key`, `needs_magic_link`)
auto-skip when the corresponding token/config is absent.
"""

from __future__ import annotations

import os
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterator

import pytest
import requests

_DEFAULT_BASE_URL = "http://localhost:7331"
_DEFAULT_TIMEOUT = 10
_REPO_ROOT = Path(__file__).resolve().parent.parent
_SPEC_PATH = _REPO_ROOT / "protocol-spec-v0.md"


# --------------------------- environment helpers ---------------------------


def _env(name: str, default: str | None = None) -> str | None:
    raw = os.environ.get(name, default)
    if raw is None or raw.strip() == "":
        return None
    return raw.strip()


def _env_int(name: str, default: int) -> int:
    raw = _env(name)
    if raw is None:
        return default
    try:
        return int(raw)
    except ValueError:
        return default


# --------------------------- session-scoped config -------------------------


@dataclass(frozen=True)
class SeifContractConfig:
    base_url: str
    api_key: str | None
    session_token: str | None
    workspace: str | None  # "{user}/{workspace}" or None
    timeout: int
    skip_magic_link: bool

    @property
    def has_api_key(self) -> bool:
        return self.api_key is not None

    @property
    def has_session(self) -> bool:
        return self.session_token is not None

    @property
    def has_workspace(self) -> bool:
        return self.workspace is not None


@pytest.fixture(scope="session")
def config() -> SeifContractConfig:
    return SeifContractConfig(
        base_url=_env("SEIF_CONTRACT_BASE_URL", _DEFAULT_BASE_URL).rstrip("/"),
        api_key=_env("SEIF_CONTRACT_API_KEY"),
        session_token=_env("SEIF_CONTRACT_SESSION_TOKEN"),
        workspace=_env("SEIF_CONTRACT_TEST_WORKSPACE"),
        timeout=_env_int("SEIF_CONTRACT_REQUEST_TIMEOUT", _DEFAULT_TIMEOUT),
        skip_magic_link=_env("SEIF_CONTRACT_SKIP_MAGIC_LINK") == "1",
    )


# --------------------------- HTTP session ---------------------------------


@pytest.fixture(scope="session")
def http(config: SeifContractConfig) -> Iterator[requests.Session]:
    sess = requests.Session()
    sess.headers.update({
        "User-Agent": "seif-protocol-contract-tests/0.0.1",
        "X-Seif-Client": "seif-protocol-contract-tests/0.0.1",
    })
    yield sess
    sess.close()


def _url(config: SeifContractConfig, path: str) -> str:
    """Join base_url + path (path starts with /)."""
    if not path.startswith("/"):
        path = "/" + path
    return config.base_url + path


@pytest.fixture
def url(config: SeifContractConfig):
    """Return a callable that joins paths to base_url."""
    def _make(path: str) -> str:
        return _url(config, path)
    return _make


# --------------------------- auth header helpers ---------------------------


@pytest.fixture
def api_key_headers(config: SeifContractConfig) -> dict[str, str]:
    if not config.has_api_key:
        pytest.skip("SEIF_CONTRACT_API_KEY not set")
    return {"Authorization": f"Bearer {config.api_key}"}


@pytest.fixture
def session_headers(config: SeifContractConfig) -> dict[str, str]:
    if not config.has_session:
        pytest.skip("SEIF_CONTRACT_SESSION_TOKEN not set")
    return {"Authorization": f"Bearer {config.session_token}"}


@pytest.fixture
def idempotency_key() -> str:
    return str(uuid.uuid4())


# --------------------------- server reachability ---------------------------


@pytest.fixture(scope="session", autouse=True)
def _server_reachable(config: SeifContractConfig, request: pytest.FixtureRequest) -> None:
    """Ping the server at session start; if unreachable, skip all 'server' tests."""
    # Only enforce when at least one test is marked server (cheap probe otherwise).
    try:
        r = requests.get(_url(config, "/v1/meta/health"), timeout=config.timeout)
        if r.status_code >= 500:
            pytest.skip(f"server returned {r.status_code} for /v1/meta/health")
    except requests.RequestException as exc:
        # Defer to per-test skip — tests that don't actually hit the server can still run.
        request.config.cache.set("seif/server_unreachable_reason", str(exc))


@pytest.fixture
def require_server(config: SeifContractConfig, request: pytest.FixtureRequest) -> None:
    reason = request.config.cache.get("seif/server_unreachable_reason", None)
    if reason:
        pytest.skip(f"server not reachable at {config.base_url}: {reason}")


# --------------------------- mark-based auto-skip --------------------------


def pytest_collection_modifyitems(config: pytest.Config, items: list[pytest.Item]) -> None:
    """Auto-skip tests whose marks require config not present in env."""
    api_key = os.environ.get("SEIF_CONTRACT_API_KEY", "").strip()
    session = os.environ.get("SEIF_CONTRACT_SESSION_TOKEN", "").strip()
    skip_magic = os.environ.get("SEIF_CONTRACT_SKIP_MAGIC_LINK", "") == "1"

    skip_api_key = pytest.mark.skip(reason="SEIF_CONTRACT_API_KEY not set")
    skip_oauth = pytest.mark.skip(reason="SEIF_CONTRACT_SESSION_TOKEN not set")
    skip_magic_link = pytest.mark.skip(reason="magic-link tests disabled (SEIF_CONTRACT_SKIP_MAGIC_LINK=1)")

    for item in items:
        if "needs_api_key" in item.keywords and not api_key:
            item.add_marker(skip_api_key)
        if "needs_oauth" in item.keywords and not session:
            item.add_marker(skip_oauth)
        if "needs_magic_link" in item.keywords and skip_magic:
            item.add_marker(skip_magic_link)


# --------------------------- response assertion helpers --------------------


def assert_error_envelope(body: Any, expected_code: str | None = None) -> dict:
    """Validate the response body matches the error envelope from spec §2.4."""
    assert isinstance(body, dict), f"error body must be JSON object, got {type(body).__name__}"
    assert "error" in body, f"error body missing 'error' key: {body!r}"
    err = body["error"]
    assert isinstance(err, dict), "error.error must be object"
    assert "code" in err and isinstance(err["code"], str), "error.code must be string"
    assert "message" in err and isinstance(err["message"], str), "error.message must be string"
    assert "request_id" in err and isinstance(err["request_id"], str), "error.request_id must be string"
    if expected_code is not None:
        assert err["code"] == expected_code, (
            f"expected error.code={expected_code!r}, got {err['code']!r}"
        )
    return err


def assert_quota_headers(headers: dict[str, str]) -> None:
    """Validate D7 rate-limit headers from spec §2.6 are present."""
    for h in ("X-Seif-Quota-Limit", "X-Seif-Quota-Remaining", "X-Seif-Quota-Reset"):
        assert h in headers, f"response missing {h} header"


def assert_spec_version_header(headers: dict[str, str]) -> None:
    """Validate spec §2.3 X-Seif-Spec-Version header."""
    assert "X-Seif-Spec-Version" in headers, "response missing X-Seif-Spec-Version header"
    assert headers["X-Seif-Spec-Version"].strip() != "", "X-Seif-Spec-Version cannot be empty"


# --------------------------- spec content access --------------------------


@pytest.fixture(scope="session")
def spec_text() -> str:
    """The full spec markdown content — useful for spec-conformance meta-tests."""
    return _SPEC_PATH.read_text(encoding="utf-8")
