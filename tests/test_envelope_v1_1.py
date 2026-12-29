"""Golden vectors for the bundle-driven SEIF-ENVELOPE-v1.1 additions."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from seif_protocol_contract.envelope_v1 import (
    MARKDOWN_BODY_KEY,
    SCOPE_V3,
    calculate_envelope_fingerprint,
    emit_envelope,
    parse_envelope,
    parse_envelope_file,
)

_CORPUS = Path(__file__).resolve().parent / "fixtures" / "envelope_v1_1"
_MANIFEST = json.loads((_CORPUS / "manifest.json").read_text(encoding="utf-8"))


def _cases() -> list[dict]:
    return [
        json.loads((_CORPUS / "fixtures" / name).read_text(encoding="utf-8"))
        for name in _MANIFEST["fixtures"]
    ]


@pytest.mark.parametrize("case", _cases(), ids=lambda case: case["name"])
def test_v1_1_golden_fingerprint_and_roundtrip(case: dict) -> None:
    env = parse_envelope_file(_CORPUS / "inputs" / case["input_file"])
    expected = case["expected"]
    assert expected["scope"] == SCOPE_V3 == _MANIFEST["hash_scope"]
    assert calculate_envelope_fingerprint(env.frontmatter, env.body) == expected[
        "canonical_hash"
    ]

    reparsed = parse_envelope(emit_envelope(env.frontmatter, env.body))
    assert calculate_envelope_fingerprint(
        reparsed.frontmatter, reparsed.body
    ) == expected["canonical_hash"]


def test_v1_1_fixture_coverage_and_legacy_corpus_count() -> None:
    assert [case["name"] for case in _cases()] == [
        "001-markdown",
        "002-seed-v3",
        "003-memo",
        "004-volatile-status",
    ]
    legacy = json.loads(
        (
            Path(__file__).resolve().parent / "fixtures" / "envelope" / "manifest.json"
        ).read_text(encoding="utf-8")
    )
    assert len(legacy["fixtures"]) == 12


def test_markdown_and_memo_metadata_are_preserved() -> None:
    markdown = parse_envelope_file(_CORPUS / "inputs" / "001-markdown.seif")
    assert markdown.body[MARKDOWN_BODY_KEY].startswith("# Canonical markdown")

    memo = parse_envelope_file(_CORPUS / "inputs" / "003-memo.seif")
    assert memo.frontmatter["constrained_by"] == ["INV-ENVELOPE-V1"]
    assert memo.frontmatter["depends_on"] == ["DESIGN-MEMO-2026-07-19-schema"]


def test_default_json_encoding_is_omitted_and_hash_compatible() -> None:
    frontmatter = {
        "protocol": "SEIF-CYCLE-v1",
        "content_type": "application/json",
        "classification": "INTERNAL",
        "instruction": "Default encoding compatibility.",
    }
    body = {"value": 1}
    emitted = emit_envelope(frontmatter, body)
    assert "content_type:" not in emitted
    assert calculate_envelope_fingerprint(
        frontmatter, body
    ) == calculate_envelope_fingerprint(
        {key: value for key, value in frontmatter.items() if key != "content_type"},
        body,
    )


def test_status_and_timestamps_are_volatile() -> None:
    env = parse_envelope_file(_CORPUS / "inputs" / "004-volatile-status.seif")
    expected = calculate_envelope_fingerprint(env.frontmatter, env.body)
    changed = dict(
        env.frontmatter,
        status="SEALED",
        updated_at="2030-01-01T00:00:00Z",
    )
    assert calculate_envelope_fingerprint(changed, env.body) == expected
