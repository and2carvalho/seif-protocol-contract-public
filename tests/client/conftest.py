"""Shared fixtures for client-side conformance tests (D6).

Client tests exercise the request-emission and response-handling contracts of
the SEIF CLI (`seif`) and the SKILL.md (`seif-skills`). They differ from
server tests in that they treat the wire spec as the assertion target rather
than the server response.

Environment variables:

  SEIF_CLI_BIN          (default: `seif` on PATH; auto-skip if not invokable)
      Path to the seif CLI binary. Tests subprocess this and assert on
      its emitted HTTP requests + exit codes + stdout/stderr shape.

  SEIF_SKILL_PATH       (default: unset → SKILL.md meta-tests skipped)
      Filesystem path to the seif-skills `SKILL.md`. Tests validate the
      Markdown contract (front-matter, HTTP endpoint references, X-Seif-Client
      header value, etc.) — they do NOT execute the skill (that requires an
      AI runtime).

  SEIF_CLI_VERSION_MIN  (default: "0.8.0")
      Minimum CLI version expected by these tests. Older CLIs auto-skip
      version-gated tests.

Marks (cf. tests/conftest.py):
  - `needs_cli`     auto-skip when CLI binary not invokable
  - `needs_skill`   auto-skip when SEIF_SKILL_PATH unset or missing

Recording HTTP fixture (D6):
  - `recording_http_server`  function-scoped in-process HTTP server that
    records every incoming request and serves canned envelopes per
    protocol-spec-v0 §4.1 (/v1/sign) and §4.2 (evidence GET). Tests point
    the CLI at it via env var `SEIF_API_URL=<recorder.url()>` (the CLI side
    is expected to honor SEIF_API_URL once the D5 verb bodies land; the
    fixture documents the expected interface).
"""

from __future__ import annotations

import json
import os
import shutil
import socket
import subprocess
import threading
from dataclasses import dataclass, field
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any, Callable, Iterator

import pytest


_DEFAULT_CLI_BIN = "seif"
_DEFAULT_VERSION_MIN = "0.8.0"


# --------------------------- CLI binary discovery -------------------------


@dataclass(frozen=True)
class CliInfo:
    bin_path: str
    is_invokable: bool
    version: str | None  # parsed semver string, or None if probe failed


def _probe_cli(bin_path: str, timeout: int = 5) -> CliInfo:
    """Probe the CLI binary for invokability + version. Never raises."""
    resolved = shutil.which(bin_path) or bin_path
    if not Path(resolved).exists() and shutil.which(bin_path) is None:
        return CliInfo(bin_path=bin_path, is_invokable=False, version=None)
    try:
        r = subprocess.run(
            [bin_path, "--version"],
            capture_output=True,
            text=True,
            timeout=timeout,
        )
    except (subprocess.TimeoutExpired, FileNotFoundError, OSError):
        return CliInfo(bin_path=bin_path, is_invokable=False, version=None)

    if r.returncode != 0:
        return CliInfo(bin_path=bin_path, is_invokable=False, version=None)

    # Parse version from stdout: expect "seif-cli/<semver>" or "<semver>"
    version = None
    out = (r.stdout + " " + r.stderr).strip()
    for token in out.split():
        if any(ch.isdigit() for ch in token):
            version = token.lstrip("v").strip(",")
            break
    return CliInfo(bin_path=bin_path, is_invokable=True, version=version)


@pytest.fixture(scope="session")
def cli_info() -> CliInfo:
    bin_path = os.environ.get("SEIF_CLI_BIN", _DEFAULT_CLI_BIN).strip() or _DEFAULT_CLI_BIN
    return _probe_cli(bin_path)


@pytest.fixture
def cli_bin(cli_info: CliInfo) -> str:
    if not cli_info.is_invokable:
        pytest.skip(f"seif CLI not invokable (SEIF_CLI_BIN={cli_info.bin_path!r})")
    return cli_info.bin_path


def run_cli(
    bin_path: str,
    args: list[str],
    env: dict[str, str] | None = None,
    timeout: int = 10,
    input_text: str | None = None,
) -> subprocess.CompletedProcess:
    """Subprocess wrapper for the CLI. Captures stdout/stderr; never raises on non-zero."""
    full_env = os.environ.copy()
    if env:
        full_env.update(env)
    return subprocess.run(
        [bin_path, *args],
        capture_output=True,
        text=True,
        timeout=timeout,
        env=full_env,
        input=input_text,
    )


# --------------------------- SKILL.md discovery --------------------------


@pytest.fixture(scope="session")
def skill_md_path() -> Path | None:
    raw = os.environ.get("SEIF_SKILL_PATH", "").strip()
    if not raw:
        return None
    p = Path(raw).expanduser().resolve()
    if not p.exists():
        return None
    return p


@pytest.fixture
def skill_md(skill_md_path: Path | None) -> Path:
    if skill_md_path is None:
        pytest.skip("SEIF_SKILL_PATH unset or file missing")
    return skill_md_path


@pytest.fixture(scope="session")
def skill_md_text(skill_md_path: Path | None) -> str | None:
    if skill_md_path is None:
        return None
    return skill_md_path.read_text(encoding="utf-8")


# --------------------------- mark-based auto-skip -------------------------


def pytest_collection_modifyitems(
    config: pytest.Config, items: list[pytest.Item]
) -> None:
    """Auto-skip `needs_cli` / `needs_skill` when their preconditions fail."""
    bin_path = os.environ.get("SEIF_CLI_BIN", _DEFAULT_CLI_BIN).strip() or _DEFAULT_CLI_BIN
    cli_present = _probe_cli(bin_path).is_invokable
    skill_path_raw = os.environ.get("SEIF_SKILL_PATH", "").strip()
    skill_present = bool(skill_path_raw) and Path(skill_path_raw).expanduser().exists()

    skip_cli = pytest.mark.skip(reason=f"seif CLI not invokable (SEIF_CLI_BIN={bin_path!r})")
    skip_skill = pytest.mark.skip(reason="SEIF_SKILL_PATH unset or file missing")

    for item in items:
        if "needs_cli" in item.keywords and not cli_present:
            item.add_marker(skip_cli)
        if "needs_skill" in item.keywords and not skill_present:
            item.add_marker(skip_skill)


# --------------------------- recording HTTP server (D6) -------------------
#
# A tiny in-process HTTP server pytest fixture. Tests point the seif CLI at
# it via `SEIF_API_URL=<recorder.url()>` and assert on the captured request
# shape (method, path, headers, body) per protocol-spec-v0 §2-§4.
#
# Design notes:
#   - stdlib only (http.server). No new pip deps.
#   - One server per test (function-scoped); listens on 127.0.0.1:<free port>.
#   - Canned responses: 201 envelope on POST /v1/sign (§4.1), 200 envelope
#     on GET /v1/{user}/{workspace}/evidence/{id} (§4.2), 404 error envelope
#     on unknown evidence ids (§2.4). Behavior configurable via the recorder
#     (`recorder.set_evidence_404(True)`) before the CLI subprocess fires.


@dataclass
class RecordedRequest:
    method: str
    path: str
    headers: dict[str, str]
    body: bytes
    body_json: Any | None  # parsed JSON if Content-Type was application/json


@dataclass
class RecordingHttpServer:
    """Pytest-facing handle for the in-process recording server."""

    host: str
    port: int
    requests: list[RecordedRequest] = field(default_factory=list)
    # Behavioral toggles a test may flip before subprocessing the CLI:
    _evidence_404: bool = False
    _server: HTTPServer | None = None
    _thread: threading.Thread | None = None

    def url(self, path: str = "") -> str:
        """Return the base URL (without trailing slash) plus optional path."""
        base = f"http://{self.host}:{self.port}"
        if not path:
            return base
        if not path.startswith("/"):
            path = "/" + path
        return base + path

    def set_evidence_404(self, value: bool = True) -> None:
        """When True, GET /v1/.../evidence/... returns 404 error envelope (§2.4)."""
        self._evidence_404 = value


def _canned_sign_response(req_body_json: Any | None) -> dict[str, Any]:
    """Build a §4.1 201 envelope. Fields are deterministic for assert-ability."""
    classification = "INTERNAL"
    if isinstance(req_body_json, dict):
        classification = req_body_json.get("classification", "INTERNAL")
    return {
        "evidence_id": "ev_0123456789abcdef",
        "canonical_hash": "a" * 64,
        "signature": "sig_b64_placeholder",
        "public_key_id": "pk_12345678",
        "signed_at": "2026-05-15T12:34:56Z",
        "workspace": {"user_slug": "and2carvalho", "workspace_slug": "proj-x"},
        "urls": {
            "canonical": "https://seifprotocol.com/and2carvalho/proj-x/v/ev_0123456789abcdef",
            "short": "https://seifprotocol.com/v/ev_0123456789abcdef",
            "api_evidence": "https://api.seifprotocol.com/v1/and2carvalho/proj-x/evidence/ev_0123456789abcdef",
        },
        "log": {
            "status": "pending",
            "entry_id": None,
            "tree_size": None,
            "inclusion_proof": None,
        },
        "quota": {
            "tier": "free",
            "limit": 100,
            "used": 1,
            "reset_at": "2026-05-16T00:00:00Z",
        },
        "bitcoin_anchor": None,
        "classification": classification,
    }


def _canned_evidence_response(evidence_id: str, user: str, workspace: str) -> dict[str, Any]:
    """Build a §4.2 200 envelope."""
    return {
        "evidence_id": evidence_id,
        "canonical_hash": "a" * 64,
        "signature": "sig_b64_placeholder",
        "public_key": {
            "id": "pk_12345678",
            "algorithm": "ed25519",
            "key_pem": "-----BEGIN PUBLIC KEY-----\nFAKE\n-----END PUBLIC KEY-----",
        },
        "artifact": {
            "kind": "diff",
            "content_type": "text/plain",
            "content_hash": "b" * 64,
            "content_size_bytes": 42,
            "content": "ZmFrZQ==",
        },
        "signed_at": "2026-05-15T12:34:56Z",
        "workspace": {
            "user_slug": user,
            "workspace_slug": workspace,
            "owner_id": "u_00000000-0000-0000-0000-000000000000",
        },
        "classification": "PUBLIC",
        "log": {
            "status": "logged",
            "entry_id": "log_00000000-0000-0000-0000-000000000000",
            "tree_size": 47291,
            "inclusion_proof": None,
        },
        "bitcoin_anchor": None,
    }


def _canned_error(code: str, message: str) -> dict[str, Any]:
    """Build a §2.4 error envelope."""
    return {
        "error": {
            "code": code,
            "message": message,
            "request_id": "req_00000000-0000-0000-0000-000000000000",
        }
    }


def _build_handler(recorder: RecordingHttpServer) -> type[BaseHTTPRequestHandler]:
    """Factory: returns a request-handler class bound to this recorder."""

    class _Handler(BaseHTTPRequestHandler):
        # Silence default access-log noise to keep pytest output clean.
        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _read_body(self) -> bytes:
            length = int(self.headers.get("Content-Length", "0") or 0)
            if length <= 0:
                return b""
            return self.rfile.read(length)

        def _record(self) -> RecordedRequest:
            body = self._read_body()
            content_type = (self.headers.get("Content-Type") or "").lower()
            body_json: Any | None = None
            if "application/json" in content_type and body:
                try:
                    body_json = json.loads(body.decode("utf-8"))
                except (UnicodeDecodeError, json.JSONDecodeError):
                    body_json = None
            headers_dict = {k: v for k, v in self.headers.items()}
            rec = RecordedRequest(
                method=self.command,
                path=self.path,
                headers=headers_dict,
                body=body,
                body_json=body_json,
            )
            recorder.requests.append(rec)
            return rec

        def _send_json(self, status: int, payload: dict[str, Any]) -> None:
            data = json.dumps(payload).encode("utf-8")
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("X-Request-Id", "req_00000000-0000-0000-0000-000000000000")
            self.send_header("X-Seif-Spec-Version", "0.1.0-rc.0")
            self.send_header("X-Seif-Quota-Limit", "100")
            self.send_header("X-Seif-Quota-Remaining", "99")
            self.send_header("X-Seif-Quota-Reset", "2026-05-16T00:00:00Z")
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self) -> None:  # noqa: N802 (BaseHTTPRequestHandler API)
            rec = self._record()
            # Drop query string for matching.
            path = rec.path.split("?", 1)[0]
            if path == "/v1/sign":
                self._send_json(201, _canned_sign_response(rec.body_json))
                return
            self._send_json(
                404, _canned_error("not_found", f"No such endpoint: POST {path}")
            )

        def do_GET(self) -> None:  # noqa: N802
            rec = self._record()
            path = rec.path.split("?", 1)[0]
            # /v1/{user}/{workspace}/evidence/{evidence_id}
            parts = path.strip("/").split("/")
            if (
                len(parts) == 5
                and parts[0] == "v1"
                and parts[3] == "evidence"
            ):
                if recorder._evidence_404:
                    self._send_json(
                        404,
                        _canned_error(
                            "evidence_not_found",
                            f"Evidence {parts[4]} not found in workspace {parts[1]}/{parts[2]}.",
                        ),
                    )
                    return
                self._send_json(
                    200, _canned_evidence_response(parts[4], parts[1], parts[2])
                )
                return
            # Legacy short-form /v1/evidence/{evidence_id}
            if len(parts) == 3 and parts[0] == "v1" and parts[1] == "evidence":
                if recorder._evidence_404:
                    self._send_json(
                        404,
                        _canned_error(
                            "evidence_not_found",
                            f"Evidence {parts[2]} not found.",
                        ),
                    )
                    return
                self._send_json(
                    200,
                    _canned_evidence_response(parts[2], "and2carvalho", "proj-x"),
                )
                return
            self._send_json(404, _canned_error("not_found", f"No such endpoint: GET {path}"))

    return _Handler


def _find_free_port() -> int:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture
def recording_http_server() -> Iterator[RecordingHttpServer]:
    """Function-scoped in-process recording HTTP server.

    Usage:
        def test_x(cli_bin, recording_http_server):
            env = {"SEIF_API_URL": recording_http_server.url()}
            r = run_cli(cli_bin, ["sign", "file.txt"], env=env)
            assert recording_http_server.requests[0].path == "/v1/sign"
    """
    host = "127.0.0.1"
    port = _find_free_port()
    recorder = RecordingHttpServer(host=host, port=port)
    handler_cls = _build_handler(recorder)
    server = HTTPServer((host, port), handler_cls)
    recorder._server = server
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    recorder._thread = thread
    thread.start()
    try:
        yield recorder
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2)
