"""Meta-tests: assert the spec markdown has the structural invariants
the test suite relies on (section headings, TBD format, etc.).

These run without a server — they validate the spec file itself.
"""

from __future__ import annotations

import re


REQUIRED_SECTIONS = [
    "## 1. Scope and non-scope",
    "## 2. Conventions",
    "## 3. Authentication — D2 hybrid",
    "## 4. Provenance plane",
    "## 5. Transparency log (D9-C, cache-backed CT)",
    "## 6. Quota and rate limits (D7 enforce-from-day-1)",
    "## 7. Workspace endpoints (amendment-002 namespacing)",
    "## 8. Schemas",
    "## 9. Versioning and evolution",
    "## 10. Open issues / TBD",
]

REQUIRED_ENDPOINTS_MENTIONED = [
    "POST /v1/sign",
    "GET /v1/{user}/{workspace}/evidence/{evidence_id}",
    "/v1/auth/oauth/github",
    "/v1/auth/magic-link",
    "/v1/auth/api-keys",
    "/v1/auth/me",
    "/v1/log/proof/{entry_id}",
    "/v1/log",
    "/v1/quota",
    "/v1/workspaces",
]


def test_spec_has_required_top_level_sections(spec_text):
    for section in REQUIRED_SECTIONS:
        assert section in spec_text, f"spec missing required section: {section!r}"


def test_spec_mentions_required_endpoints(spec_text):
    for endpoint in REQUIRED_ENDPOINTS_MENTIONED:
        assert endpoint in spec_text, f"spec missing required endpoint mention: {endpoint!r}"


def test_spec_tbd_table_format_consistent(spec_text):
    """Every tbd-NN identifier must appear inside the §10 TBD table."""
    tbd_ids = set(re.findall(r"`tbd-\d{2}-[a-z0-9-]+`", spec_text))
    assert tbd_ids, "no tbd-NN identifiers found — §10 must catalogue at least one"

    # All TBD ids must appear in row format `| tbd-NN-... | ... | ... | ... |`
    for tbd in tbd_ids:
        bare = tbd.strip("`")
        row_pattern = rf"\|\s*`{re.escape(bare)}`\s*\|"
        assert re.search(row_pattern, spec_text), (
            f"{tbd} declared but not in §10 TBD table row format"
        )


def test_spec_namespacing_amendment_referenced(spec_text):
    """The spec must reference amendment-002 url_namespacing_scheme_refinement."""
    assert "amendment-002" in spec_text, "spec must reference amendment-002 (URL namespacing)"
    assert "/{user}/{workspace}/" in spec_text, "spec must use namespaced URL form"


def test_spec_changelog_entry_for_v0(spec_text):
    assert "## Changelog" in spec_text
    assert "v0" in spec_text, "Changelog must record v0 entry"
