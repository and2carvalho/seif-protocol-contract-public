"""SEIF-EVIDENCE-v1 frame contract — cross-stack acceptance parity (c736 F2 / D6).

The golden frame fixture `02b-canonical-go-nested-evidence-frame` in
corpus/SEIF-OBJECTMODEL-PARITY-v1-draft.json is the SINGLE SOURCE OF TRUTH for
the local↔engine evidence-frame contract. It is the canonical Go nested layout
(top-level `protocol`=SEIF-EVIDENCE-v1, nested `evidence:{...}`, splayed signing
outputs) as emitted by seif-cli internal/protocol.BuildFrame after the F1
producer fix.

This test enforces the invariant that closed the push-422 artifact-validation
class: a SEIF-EVIDENCE-v1 frame stored at a `.seif` path MUST be accepted as a
RAW BLOB by every object-model that touches it — never rejected by
reject_pure_json_seif(). The allowlist is DUPLICATED across three places
(Go internal/objectmodel.JSONSeifProtocols, engine + dev-tool
_JSON_SEIF_PROTOCOLS) plus there are two producer layouts (Go nested, Python
splayed); this corpus fixture + the parity tests around it are what keep them
from drifting apart again.

Stacks asserted here (the Python side of the cross-stack contract):
  - seif_engine.objectmodel.object_model  (the engine consumer — the one whose
    reject_pure_json_seif raised the original HTTP 422)
  - seif.objectmodel.object_model         (the dev-tool reference consumer)

The Go side of the same fixture is asserted by
seif-cli/internal/objectmodel/fingerprint_test.go::TestHashArtifactParity, and
the dev-tool fingerprint reference by tests/test_objectmodel_parity.py. All four
consume the SAME corpus file, so a drift in any one stack fails a test here or
there — never silently at push time.

Run from the contract repo root:
    pytest tests/test_evidence_frame_parity.py
"""
from __future__ import annotations

import base64
import importlib
import json
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_PATH = REPO_ROOT / "corpus" / "SEIF-OBJECTMODEL-PARITY-v1-draft.json"
GOLDEN_FIXTURE_NAME = "02b-canonical-go-nested-evidence-frame"

# Side-by-side umbrella checkouts. The contract repo does not depend on either
# package at runtime; we resolve the sibling sources the same way the Go side
# walks up to find this corpus.
_ENGINE_SRC_CANDIDATES = [
    Path("/workspace/seif-projects/seif-engine/src"),
    REPO_ROOT.parent / "seif-engine" / "src",
]
_DEVTOOL_SRC_CANDIDATES = [
    Path("/workspace/seif-projects/seif/src"),
    REPO_ROOT.parent / "seif" / "src",
]


def _load_corpus() -> dict:
    if not CORPUS_PATH.exists():
        pytest.skip(f"corpus not present at {CORPUS_PATH}")
    return json.loads(CORPUS_PATH.read_text(encoding="utf-8"))


def _golden_fixture() -> dict:
    corpus = _load_corpus()
    for fx in corpus["fixtures"]:
        if fx["name"] == GOLDEN_FIXTURE_NAME:
            return fx
    pytest.fail(
        f"golden frame fixture {GOLDEN_FIXTURE_NAME!r} missing from corpus — "
        "the D6 single-source-of-truth fixture was removed or renamed"
    )


def _golden_bytes() -> bytes:
    return base64.b64decode(_golden_fixture()["input_bytes_b64"])


def _resolve_objectmodel(module_path: str, src_candidates: list[Path]):
    """Import a `<pkg>.objectmodel.object_model` module from a sibling src dir.

    SKIPs (not FAILs) when the sibling checkout is absent so this suite stays
    usable in a lone contract checkout.
    """
    for src in src_candidates:
        leaf = src.joinpath(*module_path.split(".")).with_suffix(".py")
        if leaf.exists():
            if str(src) not in sys.path:
                sys.path.insert(0, str(src))
            return importlib.import_module(module_path)
    pytest.skip(
        f"{module_path} not resolvable — expected under one of: "
        + ", ".join(str(p) for p in src_candidates)
    )


def test_golden_fixture_is_canonical_go_nested_layout():
    """The fixture really is the Go nested layout WITH the protocol stamp.

    Guards against a future edit that quietly swaps it for the splayed Python
    layout or drops the top-level `protocol` discriminator (the F1 fix).
    """
    data = json.loads(_golden_bytes().decode("utf-8"))
    assert data["protocol"] == "SEIF-EVIDENCE-v1", "top-level protocol stamp missing"
    # Nested Go layout (NOT the splayed Python `artifact:{...}` / `public_key`).
    assert isinstance(data.get("evidence"), dict), "expected nested evidence{} object"
    assert "signature_public_key" in data, "expected Go splayed signature_public_key"
    assert "artifact" not in data, "splayed Python layout leaked into the golden fixture"


@pytest.mark.parametrize(
    "module_path,src_candidates",
    [
        ("seif_engine.objectmodel.object_model", _ENGINE_SRC_CANDIDATES),
        ("seif.objectmodel.object_model", _DEVTOOL_SRC_CANDIDATES),
    ],
)
def test_golden_frame_accepted_as_blob(module_path, src_candidates, tmp_path):
    """BOTH Python object-models classify the golden frame as an accepted raw
    blob — NOT rejected, and NOT mis-parsed as a SCOPE_V3 envelope.

    This is the regression guard for the push-422 artifact-validation class:
    if reject_pure_json_seif fires on this frame, _object_hash raises
    EnvelopeFormatError and the engine returns HTTP 422 at push time.
    """
    om = _resolve_objectmodel(module_path, src_candidates)
    p = tmp_path / "ev_golden.seif"
    p.write_bytes(_golden_bytes())

    h, kind = om._object_hash(p)
    assert kind == "blob", (
        f"{module_path}._object_hash classified the golden SEIF-EVIDENCE-v1 frame "
        f"as {kind!r}, not 'blob' — the engine would reject this at push (HTTP 422 "
        "artifact-validation). Check the _JSON_SEIF_PROTOCOLS allowlist."
    )
    assert h == _golden_fixture()["expected_sha256"], (
        f"{module_path}._object_hash blob hash diverged from the committed "
        "expected_sha256 — the raw-blob byte contract drifted"
    )


@pytest.mark.parametrize(
    "module_path,src_candidates",
    [
        ("seif_engine.core.envelope_v1", _ENGINE_SRC_CANDIDATES),
        ("seif.core.envelope_impl", _DEVTOOL_SRC_CANDIDATES),
    ],
)
def test_frame_without_protocol_is_rejected(module_path, src_candidates):
    """Negative control: the SAME frame MINUS the top-level `protocol` stamp
    IS rejected by reject_pure_json_seif on both stacks.

    Proves the acceptance above is earned by the F1 producer fix (the protocol
    tag), not by the file merely starting with `{`. This is exactly the failure
    a raw-store `seif push` of an unstamped birth frame hit.
    """
    mod = _resolve_objectmodel(module_path, src_candidates)
    data = json.loads(_golden_bytes().decode("utf-8"))
    data.pop("protocol")
    unstamped = json.dumps(data, separators=(",", ":"), ensure_ascii=False)
    with pytest.raises(mod.EnvelopeFormatError):
        mod.reject_pure_json_seif(unstamped, "ev_unstamped.seif")
