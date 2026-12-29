import hashlib
import json
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CORPUS = ROOT / "corpus" / "SEIF-EVIDENCE-PROFILE-v1"

def test_profile_corpus_is_frozen_and_complete():
    manifest = json.loads((CORPUS / "manifest.json").read_text())
    raw = (CORPUS / manifest["vectors"]).read_bytes()
    assert manifest["profile"] == "observation-evidence/v1"
    assert manifest["sha256"] == hashlib.sha256(raw).hexdigest()
    vectors = json.loads(raw)["vectors"]
    ids = {v["id"] for v in vectors}
    assert len(ids) == 8
    assert {"001-valid-minimal", "003-unknown-profile-field", "005-version-mismatch", "006-missing-required", "007-canonical-order", "008-signature-tamper"} <= ids
    optional = next(v for v in vectors if v["id"] == "002-valid-optional")
    assert optional["metadata"]["generic_evidence_metadata"] == "preserved"
    assert optional["metadata"]["observation"]["sourceRevision"] == "cas:sha256:abc"
