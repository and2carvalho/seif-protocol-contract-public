"""Golden vectors for SEIF-ENVELOPE-v1 / SCOPE_V3."""

import json
from pathlib import Path

import pytest

from seif_protocol_contract.envelope_v1 import (
    calculate_envelope_fingerprint,
    emit_envelope,
    parse_envelope,
    parse_envelope_file,
)

_CORPUS = Path(__file__).resolve().parent / "fixtures" / "envelope"
_FIXTURES = _CORPUS / "fixtures"
_INPUTS = _CORPUS / "inputs"
_MANIFEST = _CORPUS / "manifest.json"


def _load_golden_cases():
    if not _MANIFEST.exists():
        return []
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    cases = []
    for fixture_name in manifest["fixtures"]:
        doc = json.loads((_FIXTURES / fixture_name).read_text(encoding="utf-8"))
        cases.append(doc)
    return cases


@pytest.mark.parametrize("case", _load_golden_cases(), ids=lambda c: c["name"])
def test_golden_corpus_fingerprint(case: dict) -> None:
    """Each committed golden vector must match envelope_v1 fingerprint."""
    input_path = _INPUTS / case["input_file"]
    env = parse_envelope_file(input_path)
    fp = calculate_envelope_fingerprint(env.frontmatter, env.body)
    assert fp == case["expected"]["canonical_hash"]
    assert case["expected"]["scope"] == "SCOPE_V3"


def test_decision_golden_roundtrip():
    sample = {
        "frontmatter": {
            "protocol": "SEIF-DECISION-v1",
            "module_id": "decision-2026-05-21-hybrid-envelope-ratification",
            "classification": "INTERNAL",
            "decay_exempt": True,
            "instruction": (
                "Architectural decision module. Frontmatter is the AI routing contract; "
                "JSON body is the canonical payload. Do not edit outside seif CLI."
            ),
        },
        "body": {
            "decided_at": "2026-05-21",
            "decided_by": "André Carvalho + claude-opus-4.7",
            "decision": {
                "what": "Adopt SEIF-ENVELOPE-v1: YAML frontmatter + JSON body for .seif artifacts",
                "why": "Discoverability for AI without losing typed protocol hashing",
            },
        },
    }
    text = emit_envelope(sample["frontmatter"], sample["body"])
    env = parse_envelope(text)
    assert env.protocol == "SEIF-DECISION-v1"
    assert "instruction" not in env.body
    assert "_instruction" not in env.body
    fp = calculate_envelope_fingerprint(env.frontmatter, env.body)
    assert len(fp) == 64


def test_rejects_pure_json():
    raw = json.dumps({"protocol": "SEIF-MODULE-v2", "_instruction": "x"})
    with pytest.raises(Exception):
        parse_envelope(raw)


def test_fingerprint_stable_with_volatile_fields():
    fm = {
        "protocol": "SEIF-DECISION-v1",
        "classification": "INTERNAL",
        "instruction": "test",
        "integrity_hash": "aaa",
    }
    body = {"status": "DRAFT"}
    fp1 = calculate_envelope_fingerprint(fm, body)
    fm2 = dict(fm, integrity_hash="bbb", signature={"x": 1})
    assert calculate_envelope_fingerprint(fm2, body) == fp1


def test_manifest_declares_scope_v3():
    if not _MANIFEST.exists():
        pytest.skip("envelope golden corpus not generated yet")
    manifest = json.loads(_MANIFEST.read_text(encoding="utf-8"))
    assert manifest["scope"] == "SCOPE_V3"
    assert manifest["spec_version"] == "envelope-v1"
    assert len(manifest["fixtures"]) == 12
