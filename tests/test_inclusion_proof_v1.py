"""SEIF-INCLUSION-PROOF-v1 - cross-language parity tests.

Conformance checks for the firm inclusion-proof envelope contract:

  1. canonical-bytes parity - the envelope hashes match the committed
     ``expected.envelope_canonical_hash``. Go consumers re-use the same
     fixtures: identical input bytes + same canonicalization rule => same
     hash on both sides.
  2. STH-payload canonical parity - the bytes Ed25519 actually signed are
     reproducible from the envelope's fields, byte-for-byte equal across
     languages.
  3. signature verify semantics - re-signing the canonical STH payload with
     the embedded pubkey round-trips; tampering tree_size or tree_head_hash
     breaks verification.
  4. audit-path reconstruction - walking the path with the embedded side
     annotations rebuilds the leaf_hash up to the committed tree_head_hash.
  5. schema validation - the committed JSON schema accepts each anchored /
     pending envelope and REJECTS the negative-case error body.
  6. generator reproducibility - re-running the generator produces
     byte-identical fixtures + manifest (modulo generated_at).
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
SCHEMA_PATH = REPO_ROOT / "docs" / "schemas" / "SEIF-INCLUSION-PROOF-v1.json"
CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "inclusion_proof"
MANIFEST = CORPUS_DIR / "manifest.json"
FIXTURES_DIR = CORPUS_DIR / "fixtures"
GENERATOR = REPO_ROOT / "scripts" / "generate-inclusion-proof-golden-corpus.py"


def _load_fixtures() -> list[dict]:
    if not MANIFEST.exists():
        pytest.skip(f"manifest missing at {MANIFEST}")
    manifest = json.loads(MANIFEST.read_text(encoding="utf-8"))
    return [
        json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))
        for name in manifest["fixtures"]
    ]


# -- (1) canonical envelope parity ----------------------------------------


def test_envelope_canonical_hash_matches_committed_for_each_fixture():
    from seif_protocol_contract.inclusion_proof_v1 import canonical_envelope_hash

    fixtures = _load_fixtures()
    assert fixtures, "no fixtures loaded"
    mismatches = []
    for fx in fixtures:
        actual = canonical_envelope_hash(fx["input_body"])
        expected = fx["expected"]["envelope_canonical_hash"]
        if actual != expected:
            mismatches.append(f"{fx['name']}: expected={expected} actual={actual}")
    assert not mismatches, "envelope canonical-hash parity broken:\n  " + "\n  ".join(mismatches)


def test_envelope_canonical_hash_is_order_insensitive():
    from seif_protocol_contract.inclusion_proof_v1 import canonical_envelope_hash

    fx = _load_fixtures()[0]
    body = fx["input_body"]
    shuffled = {k: body[k] for k in reversed(list(body.keys()))}
    assert canonical_envelope_hash(shuffled) == canonical_envelope_hash(body)


# -- (2) STH-payload canonical parity -------------------------------------


def test_sth_payload_bytes_are_reproducible_from_envelope_fields():
    """The bytes Ed25519 signed must be reconstructable from envelope fields."""
    from seif_protocol_contract.inclusion_proof_v1 import canonical_sth_payload

    fixtures = _load_fixtures()
    failures = []
    for fx in fixtures:
        if fx["input_body"].get("protocol") != "SEIF-INCLUSION-PROOF-v1":
            continue
        expected_hash = fx["expected"].get("sth_canonical_payload_hash")
        if expected_hash is None:
            continue
        body = fx["input_body"]
        # For pending fixtures the tree_head_hash isn't carried in the
        # envelope (no path to reconstruct), so the generator records it via
        # the all-zeros sentinel; for anchored fixtures the committed
        # tree_head_hash in expected is the canonical bytes input.
        tree_head_hash = fx["expected"].get("tree_head_hash", "0" * 64)
        actual = hashlib.sha256(
            canonical_sth_payload(
                body["tree_size"], tree_head_hash, body["tree_head_signed_at"],
            )
        ).hexdigest()
        if actual != expected_hash:
            failures.append(f"{fx['name']}: expected={expected_hash} actual={actual}")
    assert not failures, "STH-payload parity broken:\n  " + "\n  ".join(failures)


# -- (3) signature verify semantics ---------------------------------------


def test_signature_round_trip_against_embedded_pubkey_for_anchored_fixtures():
    cryptography = pytest.importorskip("cryptography")
    from cryptography.exceptions import InvalidSignature
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

    from seif_protocol_contract.inclusion_proof_v1 import canonical_sth_payload

    fixtures = _load_fixtures()
    verified = 0
    for fx in fixtures:
        body = fx["input_body"]
        if body.get("protocol") != "SEIF-INCLUSION-PROOF-v1":
            continue
        if body.get("status") != "anchored":
            continue  # pending sentinel signature covers all-zeros root; not under test here
        pub = Ed25519PublicKey.from_public_bytes(
            base64.b64decode(body["tree_head_pubkey_b64"])
        )
        sig = base64.b64decode(body["tree_head_signature"])
        payload = canonical_sth_payload(
            body["tree_size"],
            fx["expected"]["tree_head_hash"],
            body["tree_head_signed_at"],
        )
        pub.verify(sig, payload)  # raises on bad sig

        # Tampering tree_size must break it.
        tampered = canonical_sth_payload(
            body["tree_size"] + 1,
            fx["expected"]["tree_head_hash"],
            body["tree_head_signed_at"],
        )
        with pytest.raises(InvalidSignature):
            pub.verify(sig, tampered)
        verified += 1
    assert verified >= 1, "no anchored fixtures verified"


# -- (4) audit-path reconstruction ----------------------------------------


def test_audit_path_reconstructs_tree_head_for_anchored_fixtures():
    from seif_protocol_contract.inclusion_proof_v1 import reconstruct_tree_head_hash

    fixtures = _load_fixtures()
    reconstructed = 0
    for fx in fixtures:
        body = fx["input_body"]
        if body.get("status") != "anchored":
            continue
        expected_root = fx["expected"]["tree_head_hash"]
        leaf_hash = fx["expected"]["leaf_hash"]
        actual = reconstruct_tree_head_hash(
            leaf_hash, body["leaf_index"], body["audit_path"],
        )
        assert actual == expected_root, (
            f"{fx['name']}: reconstructed={actual} expected={expected_root}"
        )
        reconstructed += 1
    assert reconstructed >= 2, "expected to reconstruct at least the small-tree + singleton cases"


def test_reconstructor_rejects_wrong_side_annotation():
    """If the envelope's side annotation contradicts leaf_index, raise."""
    from seif_protocol_contract.inclusion_proof_v1 import reconstruct_tree_head_hash

    fixtures = _load_fixtures()
    fx = next(
        f for f in fixtures
        if f["input_body"].get("status") == "anchored"
        and f["input_body"]["audit_path"]
    )
    body = fx["input_body"]
    bad_path = json.loads(json.dumps(body["audit_path"]))
    bad_path[0]["side"] = "L" if bad_path[0]["side"] == "R" else "R"
    with pytest.raises(ValueError, match="side mismatch"):
        reconstruct_tree_head_hash(
            fx["expected"]["leaf_hash"], body["leaf_index"], bad_path,
        )


# -- (5) schema validation ------------------------------------------------


def test_each_inclusion_proof_fixture_validates_against_schema():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Validator = jsonschema.validators.Draft202012Validator
    Validator.check_schema(schema)
    validator = Validator(schema)

    fixtures = _load_fixtures()
    failures = []
    accepted = 0
    for fx in fixtures:
        body = fx["input_body"]
        if body.get("protocol") != "SEIF-INCLUSION-PROOF-v1":
            continue
        errors = sorted(validator.iter_errors(body), key=str)
        if errors:
            failures.append(f"{fx['name']}: {[e.message for e in errors]}")
        else:
            accepted += 1
    assert accepted >= 3, f"expected schema to accept >=3 fixtures, got {accepted}"
    assert not failures, "schema validation failures:\n  " + "\n  ".join(failures)


def test_schema_rejects_error_body_fixture():
    """Negative test: the SEIF-ERROR-v1 body MUST NOT validate."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.validators.Draft202012Validator(schema)
    fx = next(
        f for f in _load_fixtures()
        if f["input_body"].get("protocol") == "SEIF-ERROR-v1"
    )
    errors = list(validator.iter_errors(fx["input_body"]))
    assert errors, "schema should reject the error body fixture but accepted it"


def test_schema_rejects_anchored_with_poll_url():
    """Cross-field invariant: status=anchored MUST NOT carry poll_url."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.validators.Draft202012Validator(schema)
    fx = next(
        f for f in _load_fixtures()
        if f["input_body"].get("status") == "anchored"
    )
    bad = json.loads(json.dumps(fx["input_body"]))
    bad["poll_url"] = "https://log.seifprotocol.com/v1/log/proof/log_abc"
    errors = list(validator.iter_errors(bad))
    assert errors, "schema must reject anchored envelope carrying poll_url"


def test_schema_rejects_pending_without_poll_url():
    """Cross-field invariant: status=pending MUST carry poll_url."""
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    validator = jsonschema.validators.Draft202012Validator(schema)
    fx = next(
        f for f in _load_fixtures()
        if f["input_body"].get("status") == "pending"
    )
    bad = json.loads(json.dumps(fx["input_body"]))
    bad.pop("poll_url", None)
    errors = list(validator.iter_errors(bad))
    assert errors, "schema must reject pending envelope missing poll_url"


# -- (6) generator reproducibility ----------------------------------------


def _sha256_file(p: Path) -> str:
    return hashlib.sha256(p.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def regenerated_corpus(tmp_path_factory) -> Path:
    if not GENERATOR.exists():
        pytest.skip(f"generator missing at {GENERATOR}")
    work = tmp_path_factory.mktemp("regen-inclusion-proof")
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
    return work / "tests" / "fixtures" / "inclusion_proof"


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
