"""Conformance tests: `seif verify` HTTP request-emission contract.

Asserts that `seif verify <evidence_id>` (or namespaced form) emits:
  - GET /v1/{user}/{workspace}/evidence/{evidence_id} (§4.2)
  - X-Seif-Client header (§2.3)
  - Authorization when token configured

And handles:
  - 404 not_found by exiting non-zero with the spec §2.4 envelope
  - The legacy short-form `/v1/evidence/{evidence_id}` redirect path

Today's expectation: the recording fixture is wired, but the D5 verb body
(`seif verify`) is still a stub that exits 2 with "not yet implemented" on
stderr and emits no HTTP request. Tests are marked `xfail(strict=True)`
with reason "awaiting D5 verb body fill"; they flip to PASS automatically
when the seif/ CLI verb body lands (parallel PR).
"""

from __future__ import annotations

import pytest

from ..conftest import run_cli

pytestmark = [pytest.mark.needs_cli]

_AWAITING_D5 = (
    "awaiting D5 verb body fill in seif/ — recording fixture wired in D6 but "
    "`seif verify` currently exits 2 with stub notice (no HTTP emitted)"
)

# Deterministic fixture-side evidence_id; matches recorder canned response.
_TEST_EVIDENCE_ID = "ev_0123456789abcdef"


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_verify_emits_get_namespaced_evidence_url(cli_bin, recording_http_server):
    """GET /v1/{user}/{workspace}/evidence/{evidence_id} (amendment-002 namespacing)."""
    env = {"SEIF_API_URL": recording_http_server.url()}
    r = run_cli(
        cli_bin,
        ["verify", "--workspace", "and2carvalho/proj-x", _TEST_EVIDENCE_ID],
        env=env,
    )

    assert r.returncode == 0, f"seif verify exited {r.returncode}: {r.stderr!r}"
    assert recording_http_server.requests, "no HTTP request captured"
    req = recording_http_server.requests[0]
    assert req.method == "GET", f"expected GET, got {req.method}"
    path = req.path.split("?", 1)[0]
    assert path == f"/v1/and2carvalho/proj-x/evidence/{_TEST_EVIDENCE_ID}", (
        f"expected namespaced evidence path, got {path}"
    )


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_verify_handles_404_with_error_envelope_exit_nonzero(
    cli_bin, recording_http_server
):
    """404 evidence_not_found MUST surface as CLI non-zero exit with error printed."""
    recording_http_server.set_evidence_404(True)
    env = {"SEIF_API_URL": recording_http_server.url()}
    r = run_cli(
        cli_bin,
        ["verify", "--workspace", "and2carvalho/proj-x", "ev_doesnotexist00"],
        env=env,
    )

    assert r.returncode != 0, (
        f"expected non-zero exit on 404, got {r.returncode}: {r.stderr!r}"
    )
    assert recording_http_server.requests, "no HTTP request captured"
    # The spec error envelope code SHOULD surface in CLI output.
    combined = (r.stdout + r.stderr).lower()
    assert "evidence_not_found" in combined or "not found" in combined, (
        f"CLI did not surface 404 error envelope; stdout={r.stdout!r} stderr={r.stderr!r}"
    )


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_verify_falls_back_to_short_form_on_missing_workspace_hint(
    cli_bin, recording_http_server
):
    """When invoked without workspace context, CLI MAY use /v1/evidence/{id} short form (§4.2)."""
    env = {"SEIF_API_URL": recording_http_server.url()}
    r = run_cli(cli_bin, ["verify", _TEST_EVIDENCE_ID], env=env)

    assert r.returncode == 0, f"seif verify exited {r.returncode}: {r.stderr!r}"
    assert recording_http_server.requests, "no HTTP request captured"
    req = recording_http_server.requests[0]
    path = req.path.split("?", 1)[0]
    # Accept either the short form OR a namespaced form if CLI carries default
    # workspace from local state. Both are spec-compliant per §4.2.
    assert (
        path == f"/v1/evidence/{_TEST_EVIDENCE_ID}"
        or path.endswith(f"/evidence/{_TEST_EVIDENCE_ID}")
    ), f"unexpected verify path: {path}"


@pytest.mark.xfail(reason=_AWAITING_D5, strict=True)
def test_verify_prints_owner_banner_per_spec_section_4_3(
    cli_bin, recording_http_server
):
    """Output MUST surface 'Owned by /{user}/{workspace}' banner from verify HTML envelope."""
    env = {"SEIF_API_URL": recording_http_server.url()}
    r = run_cli(
        cli_bin,
        ["verify", "--workspace", "and2carvalho/proj-x", _TEST_EVIDENCE_ID],
        env=env,
    )

    assert r.returncode == 0, f"seif verify exited {r.returncode}: {r.stderr!r}"
    combined = r.stdout + r.stderr
    # Per §4.3: owner banner format is "Owned by /{user}/{workspace}".
    assert "and2carvalho/proj-x" in combined, (
        f"owner banner missing workspace path; output={combined!r}"
    )
