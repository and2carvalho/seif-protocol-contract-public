"""Conformance tests: skill HTTP-emission contract (D6).

When an AI agent invokes the SEIF Skill (via SKILL.md), it MUST emit:
  - POST /v1/sign with artifact envelope per §4.1
  - X-Seif-Client: seif-skill/<version> (§2.3)
  - X-Seif-Idempotency-Key (§2.5)
  - Authorization: Bearer <token>

Strategy: agents execute the skill, not a Python test. So this file tests
contracts at two layers:
  1. Recorded-trace fidelity — given a captured HTTP request from a real
     agent run, assert it conforms to the spec. (Fixture files land later.)
  2. Spec-derivation — if SKILL.md says "POST /v1/sign", we cross-check
     the spec actually defines /v1/sign with the documented shape.

Skeleton: most tests xfail (strict=False) until trace fixtures land.
"""

from __future__ import annotations

import pytest

pytestmark = [pytest.mark.needs_skill]


# ---------------------------- spec cross-check ---------------------------


def test_skill_endpoint_references_match_spec(skill_md_text, spec_text):
    """Every /v1/* endpoint mentioned in SKILL.md MUST also appear in the spec."""
    assert skill_md_text is not None
    import re

    skill_endpoints = set(re.findall(r"/v1/[a-zA-Z0-9_/{}\-]+", skill_md_text))
    # Drop trailing punctuation tokens that the regex may leave attached.
    skill_endpoints = {ep.rstrip(".,;:`)") for ep in skill_endpoints}

    missing = []
    for ep in sorted(skill_endpoints):
        # Compare path-prefix only (skill may show concrete IDs, spec uses {placeholders}).
        prefix = ep.split("{")[0].rstrip("/")
        if prefix and prefix not in spec_text:
            missing.append(ep)
    assert not missing, (
        f"SKILL.md references endpoint(s) not in spec: {missing}"
    )


# ---------------------------- recorded trace contracts -------------------


@pytest.mark.xfail(reason="recorded-trace fixture not yet provided (s103 skeleton)", strict=False)
def test_recorded_trace_post_v1_sign_carries_seif_skill_client_header():
    """Recorded `X-Seif-Client` MUST start with 'seif-skill/' for skill-invoked requests."""
    raise NotImplementedError("requires tests/client/fixtures/skill-sign-trace.json")


@pytest.mark.xfail(reason="recorded-trace fixture not yet provided (s103 skeleton)", strict=False)
def test_recorded_trace_artifact_envelope_matches_spec_section_4_1():
    """Recorded POST body's `artifact` MUST match §4.1 envelope shape."""
    raise NotImplementedError("requires tests/client/fixtures/skill-sign-trace.json")


@pytest.mark.xfail(reason="recorded-trace fixture not yet provided (s103 skeleton)", strict=False)
def test_recorded_trace_idempotency_key_is_uuid():
    """X-Seif-Idempotency-Key MUST be a UUID per §2.5."""
    raise NotImplementedError("requires tests/client/fixtures/skill-sign-trace.json")
