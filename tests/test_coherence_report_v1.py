"""SEIF-COHERENCE-REPORT-v1 - cross-language parity tests.

Three required checks per the contract brief:

  1. canonicalize parity - re-running the reference canonicalization on each
     committed fixture's ``input_body`` reproduces the committed
     ``expected.canonical_hash`` byte-for-byte. Go consumers (seif-cli) re-use
     the same fixtures: byte equality of the input_body + identical hash
     algorithm => same canonical hash on both sides.
  2. signature verify semantics - Ed25519 signing/verifying over
     ``canonicalize(body)`` round-trips (libsodium / Python cryptography both
     implement RFC-8032).
  3. schema validation - the committed JSON schema accepts the
     ``input_body`` envelopes (modulo the ``engine_signature`` /
     ``transparency_log`` blocks that the engine attaches at runtime).

Plus a generator-reproducibility test (re-run the generator, byte-compare).
"""
from __future__ import annotations

import base64
import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
SCHEMA_PATH = REPO_ROOT / "docs" / "schemas" / "SEIF-COHERENCE-REPORT-v1.json"
CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "coherence_report"
MANIFEST = CORPUS_DIR / "manifest.json"
FIXTURES_DIR = CORPUS_DIR / "fixtures"
GENERATOR = REPO_ROOT / "scripts" / "generate-coherence-report-golden-corpus.py"


def _load_fixtures() -> list[dict]:
    if not MANIFEST.exists():
        pytest.skip(f"manifest missing at {MANIFEST}")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    out = []
    for name in manifest["fixtures"]:
        out.append(json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8")))
    return out


# -- (1) canonicalize parity -----------------------------------------------


def test_canonical_hash_matches_committed_for_each_fixture():
    from seif_protocol_contract.coherence_report_v1 import canonical_hash

    fixtures = _load_fixtures()
    assert fixtures, "no fixtures loaded"
    mismatches = []
    for fx in fixtures:
        actual = canonical_hash(fx["input_body"])
        expected = fx["expected"]["canonical_hash"]
        if actual != expected:
            mismatches.append(f"{fx['name']}: expected={expected} actual={actual}")
    assert not mismatches, "canonical-hash parity broken:\n  " + "\n  ".join(mismatches)


def test_canonical_hash_ignores_engine_signature_and_transparency_log():
    """Mutating engine_signature or transparency_log MUST NOT change the hash."""
    from seif_protocol_contract.coherence_report_v1 import canonical_hash

    fixtures = _load_fixtures()
    fx = fixtures[0]
    base = json.loads(json.dumps(fx["input_body"]))
    h0 = canonical_hash(base)

    tampered = json.loads(json.dumps(base))
    tampered["engine_signature"] = {
        "alg": "ed25519",
        "key_fingerprint": "f" * 64,
        "signature": base64.b64encode(b"\x00" * 64).decode("ascii"),
        "signed_at": "2026-01-01T00:00:00+00:00",
    }
    tampered["transparency_log"] = {
        "entry_id": "ent-xyz",
        "log_url": "https://log.seifprotocol.com/v1/entries/ent-xyz",
        "merkle_path": ["abc"],
        "tree_size": 99,
        "tree_head_signature": "sig",
        "leaf_index": 0,
    }
    assert canonical_hash(tampered) == h0


def test_canonical_hash_is_order_insensitive():
    """Re-ordering top-level keys must not change the canonical hash."""
    from seif_protocol_contract.coherence_report_v1 import canonical_hash

    fx = _load_fixtures()[0]
    body = fx["input_body"]
    shuffled = {k: body[k] for k in reversed(list(body.keys()))}
    assert canonical_hash(shuffled) == canonical_hash(body)


# -- (2) signature verify semantics ---------------------------------------


def test_signature_round_trip_over_canonical_bytes():
    """Engine-side semantics: sign(canonicalize(body)), verify with pubkey."""
    cryptography = pytest.importorskip("cryptography")
    from cryptography.hazmat.primitives.asymmetric.ed25519 import (  # noqa: F401
        Ed25519PrivateKey, Ed25519PublicKey,
    )
    from seif_protocol_contract.coherence_report_v1 import canonicalize

    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    fx = _load_fixtures()[0]
    msg = canonicalize(fx["input_body"])
    sig = priv.sign(msg)
    # round-trip
    pub.verify(sig, msg)

    # tampering the body MUST break verification
    tampered_body = json.loads(json.dumps(fx["input_body"]))
    tampered_body["audit_result"]["memos_total"] = 99999
    from cryptography.exceptions import InvalidSignature
    with pytest.raises(InvalidSignature):
        pub.verify(sig, canonicalize(tampered_body))


# -- (3) schema validation ------------------------------------------------


def test_each_fixture_body_validates_against_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator_cls = jsonschema.validators.Draft202012Validator
    validator_cls.check_schema(schema)
    validator = validator_cls(schema)

    fixtures = _load_fixtures()
    failures = []
    for fx in fixtures:
        body = fx["input_body"]
        # error fixture intentionally uses a different protocol id - skip the
        # schema check for it (covered by a separate response-shape contract).
        if body.get("protocol") != "SEIF-COHERENCE-REPORT-v1":
            continue
        # Attach a synthetic engine_signature so the body satisfies the
        # required-fields list (signature semantics already tested above).
        candidate = dict(body)
        candidate["engine_signature"] = {
            "alg": "ed25519",
            "key_fingerprint": "0" * 64,
            "signature": base64.b64encode(b"\x00" * 64).decode("ascii"),
            "signed_at": "2026-05-26T14:00:00+00:00",
        }
        errors = sorted(validator.iter_errors(candidate), key=str)
        if errors:
            failures.append(f"{fx['name']}: {[e.message for e in errors]}")
    assert not failures, "schema validation failures:\n  " + "\n  ".join(failures)


# -- (4) generator reproducibility ----------------------------------------


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def regenerated_corpus(tmp_path_factory) -> Path:
    if not GENERATOR.exists():
        pytest.skip(f"generator missing at {GENERATOR}")
    work = tmp_path_factory.mktemp("regen-coherence-report")
    (work / "scripts").mkdir()
    (work / "src" / "seif_protocol_contract").mkdir(parents=True)
    shutil.copy2(GENERATOR, work / "scripts" / GENERATOR.name)
    shutil.copytree(
        REPO_ROOT / "src" / "seif_protocol_contract",
        work / "src" / "seif_protocol_contract",
        dirs_exist_ok=True,
    )
    proc = subprocess.run(
        [sys.executable, str(work / "scripts" / GENERATOR.name)],
        capture_output=True, text=True, cwd=str(work),
    )
    assert proc.returncode == 0, f"generator failed: {proc.stderr}"
    return work / "tests" / "fixtures" / "coherence_report"


def test_regenerated_fixtures_byte_match(regenerated_corpus: Path):
    diffs = []
    for committed in sorted(FIXTURES_DIR.glob("*.json")):
        regen = regenerated_corpus / "fixtures" / committed.name
        if not regen.exists():
            diffs.append(f"{committed.name}: missing in regenerated set")
            continue
        if _sha256_file(committed) != _sha256_file(regen):
            diffs.append(f"{committed.name}: byte mismatch")
    assert not diffs, (
        "Fixture immutability VIOLATED. Bump spec_version + regenerate. "
        "Differences:\n  " + "\n  ".join(diffs)
    )


def test_regenerated_manifest_matches_modulo_generated_at(regenerated_corpus: Path):
    committed = json.loads(MANIFEST.read_text(encoding="utf-8"))
    regen = json.loads((regenerated_corpus / "manifest.json").read_text(encoding="utf-8"))
    committed.pop("generated_at", None)
    regen.pop("generated_at", None)
    assert committed == regen
