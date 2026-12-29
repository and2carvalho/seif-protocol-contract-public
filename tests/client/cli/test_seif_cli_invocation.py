"""Conformance tests: `seif` CLI invocation surface (D5/D6).

These tests subprocess the CLI and assert it advertises the expected verbs
and version envelope per spec §1 and the D5 deliverable. They do NOT exercise
end-to-end signing or verifying — those live in test_seif_sign_emission.py
and test_seif_verify_emission.py.

Auto-skip when the CLI binary is not invokable (SEIF_CLI_BIN, see conftest).
"""

from __future__ import annotations

import re

import pytest

from ..conftest import run_cli

pytestmark = [pytest.mark.needs_cli]


# ---------------------------- version + help -----------------------------


def test_cli_version_flag_exits_zero(cli_bin):
    r = run_cli(cli_bin, ["--version"])
    assert r.returncode == 0, f"seif --version exited {r.returncode}: {r.stderr!r}"
    out = (r.stdout + r.stderr).strip()
    assert any(ch.isdigit() for ch in out), f"--version output has no digits: {out!r}"


def test_cli_help_flag_exits_zero(cli_bin):
    r = run_cli(cli_bin, ["--help"])
    assert r.returncode == 0, f"seif --help exited {r.returncode}: {r.stderr!r}"
    # Help text should at least name the tool.
    combined = r.stdout + r.stderr
    assert "seif" in combined.lower(), "help text does not mention 'seif'"


# ---------------------------- D5 verbs surface ---------------------------
#
# Per spec §1 + D5 deliverable: `seif <verb>` becomes a full primitive for
# workspace / sign / log / verify / pull / inbox. Flag form (`--sign FILE`)
# is deprecated. These tests assert the verbs are discoverable; deep
# behavior lives in dedicated test files.


D5_VERBS = ["workspace", "sign", "log", "verify", "pull", "inbox"]


@pytest.mark.parametrize("verb", D5_VERBS)
@pytest.mark.xfail(
    reason="D5 verb scaffolding pending (s103 task #5). Will flip green once seif/ PR lands.",
    strict=True,
)
def test_cli_verb_help_dispatches_to_subparser(cli_bin, verb):
    """`seif <verb> --help` MUST emit verb-specific help (`usage: seif <verb>...`),
    not the outer wrapper help. Today the wrapper intercepts --help globally,
    so this fails until D5 wires verbs into argparse subparsers."""
    r = run_cli(cli_bin, [verb, "--help"])
    assert r.returncode == 0, (
        f"seif {verb} --help exited {r.returncode}: {r.stderr!r}"
    )
    combined = r.stdout + r.stderr
    # Reject the outer wrapper signature.
    assert "S.E.I.F. — one command, full protocol" not in combined, (
        f"seif {verb} --help showed wrapper-level help, not verb-specific help"
    )
    # Verb-specific help should advertise the verb in its usage line.
    assert f"usage: seif {verb}" in combined.lower(), (
        f"seif {verb} --help missing 'usage: seif {verb}' line; got: {combined[:200]!r}"
    )


# ---------------------------- X-Seif-Client header sanity ----------------
#
# The CLI MUST advertise a client identifier on every authenticated HTTP
# call (spec §2.3: `X-Seif-Client: seif-cli/<version>`). This test only
# validates the version string is well-formed; full HTTP capture lives in
# test_seif_sign_emission.py.


def test_cli_version_string_is_semver_like(cli_info):
    if cli_info.version is None:
        pytest.skip("CLI did not report a version string")
    # SemVer permits both a prerelease and build metadata, in that order.
    pattern = (
        r"^\d+\.\d+\.\d+"
        r"(?:-[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?"
        r"(?:\+[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*)?$"
    )
    assert re.fullmatch(pattern, cli_info.version), (
        f"CLI version {cli_info.version!r} does not look like semver"
    )
