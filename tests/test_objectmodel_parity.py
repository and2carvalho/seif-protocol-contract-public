"""SEIF-OBJECTMODEL-PARITY-v1-draft — Python-side regression guard.

The Go-side test (seif-cli/internal/objectmodel/fingerprint_test.go) is the
load-bearing parity assertion: it consumes this corpus and asserts every Go
fingerprint matches expected_sha256 byte-for-byte. THIS test is the dual
canary: it re-runs the Python reference fingerprint functions over the same
corpus and confirms the committed expected_sha256 values still hold.

If THIS test fails, the Python reference behavior changed and either:
  (a) the corpus must be regenerated + Go re-verified, OR
  (b) the Python change is a regression and should be reverted.

Either way, a Go-side failure with this test passing means the Go port
diverged; a Go-side success with this test failing means the corpus is
stale. Both directions are caught.

Run from the contract repo root:
    pytest tests/test_objectmodel_parity.py

Corpus owner: agent-N@s263 (c273 Wave 11, draft pending owner ratification).
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_PATH = REPO_ROOT / "corpus" / "SEIF-OBJECTMODEL-PARITY-v1-draft.json"

# Locate the Python seif reference implementation. The contract repo does not
# depend on the seif package at runtime, so we resolve the side-by-side
# umbrella checkout the same way the Go side walks up to find this corpus.
_SEIF_CANDIDATES = [
    Path("/workspace/seif-projects/seif/src"),
    REPO_ROOT.parent / "seif" / "src",
]


def _ensure_seif_importable() -> None:
    for src in _SEIF_CANDIDATES:
        if (src / "seif" / "core" / "fingerprint.py").exists():
            sys.path.insert(0, str(src))
            return
    pytest.skip(
        "seif reference implementation not resolvable — "
        "expected at one of: " + ", ".join(str(p) for p in _SEIF_CANDIDATES)
    )


def _load_corpus() -> dict:
    if not CORPUS_PATH.exists():
        pytest.skip(f"corpus not present at {CORPUS_PATH}")
    return json.loads(CORPUS_PATH.read_text(encoding="utf-8"))


def _hash_scope_v2_json(input_bytes: bytes) -> str:
    from seif.core.fingerprint import SCOPE_V2, calculate_fingerprint
    data = json.loads(input_bytes.decode("utf-8"))
    assert isinstance(data, dict), "SCOPE_V2 fixture decoded to non-dict"
    return calculate_fingerprint(data, scope=SCOPE_V2)


def _hash_scope_v3_envelope(input_bytes: bytes) -> str:
    from seif.core.envelope_impl import (
        calculate_envelope_fingerprint,
        parse_envelope,
    )
    env = parse_envelope(input_bytes.decode("utf-8"))
    return calculate_envelope_fingerprint(env.frontmatter, env.body)


def _hash_raw_blob(input_bytes: bytes) -> str:
    return hashlib.sha256(input_bytes).hexdigest()


_HASHERS = {
    "SCOPE_V2_json_dict": _hash_scope_v2_json,
    "SCOPE_V3_envelope": _hash_scope_v3_envelope,
    "raw_sha256_blob": _hash_raw_blob,
    "raw_sha256_blob_engine_wire_seif": _hash_raw_blob,
}


def test_corpus_parses_and_declares_required_metadata():
    """The corpus file is well-formed and declares the protocol id + at least
    one fixture per scope category the brief enumerated."""
    corpus = _load_corpus()
    assert corpus["protocol_id"] == "SEIF-OBJECTMODEL-PARITY-v1-draft"
    assert corpus["spec_version"] == "objectmodel-parity-v1-draft"
    assert isinstance(corpus.get("fixtures"), list)
    assert len(corpus["fixtures"]) >= 7, (
        "brief §A mandates at least 7 fixture categories — corpus has only "
        f"{len(corpus['fixtures'])}"
    )
    scopes_seen = {fx["fingerprint_scope"] for fx in corpus["fixtures"]}
    expected_scopes = set(_HASHERS.keys())
    missing = expected_scopes - scopes_seen
    assert not missing, f"corpus missing scope coverage: {sorted(missing)}"


def test_each_fixture_matches_committed_expected_sha256():
    """Python-side regression guard: re-run the reference fingerprint
    functions over every fixture's input_bytes_b64 and assert the result
    byte-equals the committed expected_sha256.

    A failure here means either (a) the Python reference algorithm changed
    out from under the committed corpus (regenerate + re-ratify), or (b) the
    corpus was hand-edited to a value the reference does not produce.
    """
    _ensure_seif_importable()
    corpus = _load_corpus()
    mismatches: list[str] = []
    for fx in corpus["fixtures"]:
        hasher = _HASHERS.get(fx["fingerprint_scope"])
        if hasher is None:
            mismatches.append(
                f"{fx['name']}: unknown fingerprint_scope {fx['fingerprint_scope']!r}"
            )
            continue
        try:
            raw = base64.b64decode(fx["input_bytes_b64"])
        except Exception as exc:  # noqa: BLE001 — surface a clear test failure
            mismatches.append(f"{fx['name']}: input_bytes_b64 decode: {exc}")
            continue
        try:
            actual = hasher(raw)
        except Exception as exc:  # noqa: BLE001
            mismatches.append(f"{fx['name']}: hasher raised {type(exc).__name__}: {exc}")
            continue
        if actual != fx["expected_sha256"]:
            mismatches.append(
                f"{fx['name']} ({fx['fingerprint_scope']})\n"
                f"    committed: {fx['expected_sha256']}\n"
                f"    actual:    {actual}"
            )
    assert not mismatches, (
        "Python reference no longer reproduces committed expected_sha256 for:\n  "
        + "\n  ".join(mismatches)
    )


def test_scope_v2_strips_volatile_keys_fixture_present():
    """Spot-check the load-bearing negative case: at least one SCOPE_V2 fixture
    exercises the {fingerprint, integrity_hash, signature} strip contract.

    Without this fixture in the corpus, a Go port that forgot to strip would
    silently produce divergent hashes only in live workspaces where signed
    modules occur — and that drift would surface as engine-rejected pushes,
    not as a parity test failure. The fixture is mandatory.
    """
    corpus = _load_corpus()
    volatile_keys = {"fingerprint", "integrity_hash", "signature"}
    found = False
    for fx in corpus["fixtures"]:
        if fx["fingerprint_scope"] != "SCOPE_V2_json_dict":
            continue
        raw = base64.b64decode(fx["input_bytes_b64"])
        data = json.loads(raw.decode("utf-8"))
        if not isinstance(data, dict):
            continue
        if volatile_keys & set(data.keys()):
            found = True
            break
    assert found, (
        "no SCOPE_V2 fixture in the corpus carries a volatile key "
        "(fingerprint / integrity_hash / signature). The strip contract is "
        "untested. Add one before owner ratification."
    )
