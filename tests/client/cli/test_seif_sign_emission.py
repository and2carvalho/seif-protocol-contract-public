"""Conformance tests: `seif sign` HTTP request-emission contract.

Asserts that `seif sign <file>` emits a POST /v1/sign with:
  - artifact.kind / artifact.content_type / artifact.content (§4.1)
  - X-Seif-Client header carrying seif-cli/<version> (§2.3)
  - X-Seif-Idempotency-Key generated client-side (§2.5)
  - Authorization: Bearer <token> when API key configured

Strategy: point the CLI at a tiny in-process recording HTTP server
(`recording_http_server` fixture) and assert on the captured request.
The server returns canned 201 envelopes so the CLI exits 0 and we exercise
its output path too.

Today's expectation: the recording fixture is wired, but the D5 verb body
(`seif sign`) is still a stub that exits 2 with "not yet implemented" on
stderr and emits no HTTP request. Tests are marked `xfail(strict=True)`
with the reason "awaiting D5 verb body fill"; they flip to PASS automatically
when the seif/ CLI verb body lands (parallel PR).
"""

from __future__ import annotations

import re

import pytest

from ..conftest import run_cli

pytestmark = [pytest.mark.needs_cli]


# Common reason string for xfails awaiting the D5 verb body fill.
_AWAITING_D5 = (
    "awaiting D5 verb body fill in seif/ — recording fixture wired in D6 but "
    "`seif sign` currently exits 2 with stub notice (no HTTP emitted)"
)

# Synthetic API key for the bearer-header test. Random fake; never a real key.
_FAKE_API_KEY = "fake_test_" + "value_" * 4 + "z"


def _write_sample(tmp_path, name: str = "sample.txt", content: str = "hello world\n") -> str:
    p = tmp_path / name
    p.write_text(content, encoding="utf-8")
    return str(p)


# ---------------------------- emission tests -----------------------------


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_sign_emits_post_v1_sign_with_artifact_envelope(
    cli_bin, recording_http_server, tmp_path
):
    """POST /v1/sign body MUST contain artifact={kind, content_type, content, metadata}."""
    sample = _write_sample(tmp_path)
    env = {"SEIF_API_URL": recording_http_server.url()}
    r = run_cli(cli_bin, ["sign", sample], env=env)

    assert r.returncode == 0, (
        f"seif sign exited {r.returncode}: {r.stderr!r}"
    )
    assert len(recording_http_server.requests) >= 1, (
        "no HTTP request captured by recording server"
    )
    req = recording_http_server.requests[0]
    assert req.method == "POST", f"expected POST, got {req.method}"
    assert req.path.split("?", 1)[0] == "/v1/sign", (
        f"expected /v1/sign, got {req.path}"
    )
    assert req.body_json is not None, "request body was not JSON"
    artifact = req.body_json.get("artifact")
    assert isinstance(artifact, dict), f"artifact missing from body: {req.body_json}"
    for field in ("kind", "content_type", "content"):
        assert field in artifact, f"artifact.{field} missing"


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_sign_emits_x_seif_client_header(cli_bin, recording_http_server, tmp_path):
    """X-Seif-Client MUST start with 'seif-cli/' followed by semver (§2.3)."""
    sample = _write_sample(tmp_path)
    env = {"SEIF_API_URL": recording_http_server.url()}
    r = run_cli(cli_bin, ["sign", sample], env=env)

    assert r.returncode == 0, f"seif sign exited {r.returncode}: {r.stderr!r}"
    assert recording_http_server.requests, "no HTTP request captured"
    req = recording_http_server.requests[0]
    client = req.headers.get("X-Seif-Client") or req.headers.get("x-seif-client")
    assert client is not None, f"X-Seif-Client header missing; got headers={list(req.headers)}"
    assert client.startswith("seif-cli/"), (
        f"X-Seif-Client must start with 'seif-cli/', got {client!r}"
    )
    suffix = client[len("seif-cli/"):]
    assert re.match(r"^\d+\.\d+(\.\d+)?([-+][\w.-]+)?$", suffix), (
        f"X-Seif-Client suffix {suffix!r} is not semver-like"
    )


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_sign_emits_idempotency_key_header(cli_bin, recording_http_server, tmp_path):
    """X-Seif-Idempotency-Key MUST be a UUID generated per-invocation (§2.5)."""
    sample = _write_sample(tmp_path)
    env = {"SEIF_API_URL": recording_http_server.url()}
    r = run_cli(cli_bin, ["sign", sample], env=env)

    assert r.returncode == 0, f"seif sign exited {r.returncode}: {r.stderr!r}"
    assert recording_http_server.requests, "no HTTP request captured"
    req = recording_http_server.requests[0]
    idem = req.headers.get("X-Seif-Idempotency-Key") or req.headers.get(
        "x-seif-idempotency-key"
    )
    assert idem is not None, (
        f"X-Seif-Idempotency-Key missing; got headers={list(req.headers)}"
    )
    # UUID-like: 8-4-4-4-12 hex groups (case-insensitive).
    uuid_re = re.compile(
        r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$"
    )
    assert uuid_re.match(idem), f"X-Seif-Idempotency-Key not UUID-shaped: {idem!r}"


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_sign_emits_authorization_bearer_when_api_key_set(
    cli_bin, recording_http_server, tmp_path
):
    """Authorization: Bearer <api_key> MUST be present when SEIF_API_KEY env is set."""
    sample = _write_sample(tmp_path)
    env = {
        "SEIF_API_URL": recording_http_server.url(),
        "SEIF_API_KEY": _FAKE_API_KEY,
    }
    r = run_cli(cli_bin, ["sign", sample], env=env)

    assert r.returncode == 0, f"seif sign exited {r.returncode}: {r.stderr!r}"
    assert recording_http_server.requests, "no HTTP request captured"
    req = recording_http_server.requests[0]
    auth = req.headers.get("Authorization") or req.headers.get("authorization")
    assert auth is not None, f"Authorization header missing; got headers={list(req.headers)}"
    assert auth == f"Bearer {_FAKE_API_KEY}", (
        f"expected 'Bearer <api_key>', got {auth!r}"
    )


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_sign_classification_flag_passes_through_to_request_body(
    cli_bin, recording_http_server, tmp_path
):
    """`seif sign --classification INTERNAL` MUST set classification in body (§4.1)."""
    sample = _write_sample(tmp_path)
    env = {"SEIF_API_URL": recording_http_server.url()}
    r = run_cli(
        cli_bin,
        ["sign", "--classification", "INTERNAL", sample],
        env=env,
    )

    assert r.returncode == 0, f"seif sign exited {r.returncode}: {r.stderr!r}"
    assert recording_http_server.requests, "no HTTP request captured"
    req = recording_http_server.requests[0]
    assert req.body_json is not None, "request body was not JSON"
    assert req.body_json.get("classification") == "INTERNAL", (
        f"expected classification=INTERNAL in body, got {req.body_json!r}"
    )


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_sign_non_zero_exit_on_server_4xx_with_error_envelope(
    cli_bin, recording_http_server, tmp_path
):
    """When server returns 4xx with error envelope (§2.4), CLI exits non-zero and prints code+message.

    Today the stub verb exits 2 deterministically without ever emitting an
    HTTP request, so the assertions below (which require a captured /v1/sign
    request *and* a surfaced spec error code) all fail. Once the verb body
    lands, the recorder will need a 4xx-coercing toggle on /v1/sign to drive
    this end-to-end; for now the assertion shape pins the target.
    """
    sample = _write_sample(tmp_path)
    env = {"SEIF_API_URL": recording_http_server.url()}
    r = run_cli(cli_bin, ["sign", sample], env=env)

    # Require the CLI to have actually hit /v1/sign before we accept its exit
    # code as meaningful. The stub verb fails this gate cleanly.
    sign_posts = [
        rec for rec in recording_http_server.requests
        if rec.method == "POST" and rec.path.split("?", 1)[0] == "/v1/sign"
    ]
    assert sign_posts, (
        "no POST /v1/sign captured; CLI exited without hitting the wire "
        f"(returncode={r.returncode}, stderr={r.stderr!r})"
    )
    assert r.returncode != 0, (
        f"expected non-zero exit on 4xx, got returncode={r.returncode}, "
        f"stderr={r.stderr!r}"
    )
    combined = (r.stdout + r.stderr).lower()
    assert "error" in combined or "code" in combined, (
        f"CLI did not surface error envelope; stdout={r.stdout!r} stderr={r.stderr!r}"
    )
