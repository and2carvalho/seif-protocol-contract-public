"""Consolidated compatibility & deprecation matrix for the 8 candidate v1 contracts.

Covers corpora 060-perspective and 072..078:
- every corpus index exists and all referenced valid/invalid files exist
- canonical dot-separated schema identifiers (e.g., seif.composition.v1, never hyphenated)
- closed v1 schemas reject unknown top-level members
- release-candidate-v1.md corpus index SHA-256 digests match disk when seif-protocol is available
"""

from __future__ import annotations

import copy
import hashlib
import json
import os
import re
from pathlib import Path
from typing import Any

import jsonschema
import pytest
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus"
PROTOCOL_ROOT = Path(os.environ.get("SEIF_PROTOCOL_DIR") or str(ROOT.parent / "seif-protocol"))
SCHEMA_ROOT = Path(os.environ.get("SEIF_SCHEMA_DIR") or str(ROOT.parent / "seif-schema"))

CONTRACT_CORPORA = (
    ("060-perspective", "seif.perspective.v1", "valid/agent-fresh.json", None),
    ("072-object-ref-v1", "seif.object-ref.v1", "valid/scoped-digest.json", None),
    ("073-observation-v1", "seif.observation.v1", "valid/effective-fresh.json", None),
    ("074-typed-relation-v1", "seif.typed-relation.v1", "valid/depends-on.json", None),
    ("075-operation-v1", "seif.operation.v1", "valid/allowed-consumer-confirmed.json", None),
    ("076-package-v1", "seif.package.v1", "valid/package.json", None),
    ("077-composition-v1", "seif.composition.v1", "valid/composition.json", None),
    ("078-member-control-v1", "seif.member-control.v1", "valid/paused-with-owner-receipt.json", "control"),
)


def _load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def _sha256(path: Path) -> str:
    return "sha256:" + hashlib.sha256(path.read_bytes()).hexdigest()


def _load_protocol_registry() -> Registry:
    schemas_dir = PROTOCOL_ROOT / "spec" / "core" / "schemas"
    if not schemas_dir.is_dir():
        pytest.skip(f"seif-protocol schemas unavailable: {schemas_dir}")
    resources = []
    for path in sorted(schemas_dir.glob("*.schema.json")):
        schema = _load(path)
        if "$id" in schema:
            resources.append((schema["$id"], Resource.from_contents(schema)))
    return Registry().with_resources(resources)


def _load_perspective_validator() -> jsonschema.Draft202012Validator:
    persp_dir = SCHEMA_ROOT / "schemas" / "perspective"
    if not persp_dir.is_dir():
        pytest.skip(f"stable perspective schema unavailable: {persp_dir}")
    loaded = [_load(p) for p in sorted(persp_dir.rglob("*.schema.json"))]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in loaded)
    root = _load(persp_dir / "perspective-v1.schema.json")
    return jsonschema.Draft202012Validator(root, registry=registry)


def _extract_sample(doc: Any, key: str | None) -> Any:
    return doc[key] if key is not None else doc


@pytest.mark.parametrize("folder,expected_schema,sample_rel,sample_key", CONTRACT_CORPORA)
def test_corpus_index_and_canonical_identifier(
    folder: str, expected_schema: str, sample_rel: str, sample_key: str | None
):
    corpus_dir = CORPUS / folder
    index_path = corpus_dir / "index.json"
    assert index_path.is_file(), f"missing corpus index: {index_path}"
    index = _load(index_path)

    if "cases" in index:
        for case in index["cases"]:
            assert (corpus_dir / case["path"]).is_file(), case["path"]
    else:
        for key in ("valid", "invalid"):
            for entry in index.get(key, []):
                rel = entry["path"] if isinstance(entry, dict) else entry
                assert (corpus_dir / rel).is_file(), f"{folder}/{rel}"

    sample = _extract_sample(_load(corpus_dir / sample_rel), sample_key)
    assert sample["schema"] == expected_schema
    assert re.fullmatch(r"seif\.[a-z][a-z0-9-]*\.v1", sample["schema"])


def test_composition_rejects_hyphenated_schema_id_l03_anchor():
    schemas_dir = PROTOCOL_ROOT / "spec" / "core" / "schemas"
    if not schemas_dir.is_dir():
        pytest.skip(f"seif-protocol schemas unavailable: {schemas_dir}")
    registry = _load_protocol_registry()
    schema = _load(schemas_dir / "seif.composition.v1.schema.json")
    validator = jsonschema.Draft202012Validator(schema, registry=registry)
    valid = _load(CORPUS / "077-composition-v1" / "valid" / "composition.json")
    assert validator.is_valid(valid)
    hyphenated = copy.deepcopy(valid)
    hyphenated["schema"] = "seif-composition.v1"
    assert not validator.is_valid(hyphenated)


@pytest.mark.parametrize("folder,expected_schema,sample_rel,sample_key", CONTRACT_CORPORA)
def test_closed_v1_schemas_reject_unknown_top_level_member(
    folder: str, expected_schema: str, sample_rel: str, sample_key: str | None
):
    sample = _extract_sample(_load(CORPUS / folder / sample_rel), sample_key)
    mutated = copy.deepcopy(sample)
    mutated["unexpected_extension_field"] = True

    if expected_schema == "seif.perspective.v1":
        validator = _load_perspective_validator()
    else:
        schemas_dir = PROTOCOL_ROOT / "spec" / "core" / "schemas"
        if not schemas_dir.is_dir():
            pytest.skip(f"seif-protocol schemas unavailable: {schemas_dir}")
        registry = _load_protocol_registry()
        schema = _load(schemas_dir / f"{expected_schema}.schema.json")
        validator = jsonschema.Draft202012Validator(schema, registry=registry)

    assert validator.is_valid(sample), f"valid sample rejected for {expected_schema}"
    assert not validator.is_valid(mutated), f"unknown member accepted for {expected_schema}"


def test_release_candidate_v1_corpus_digests_match():
    rc_path = PROTOCOL_ROOT / "spec" / "core" / "contracts" / "release-candidate-v1.md"
    if not rc_path.is_file():
        pytest.skip(f"release-candidate-v1.md unavailable: {rc_path}")
    text = rc_path.read_text(encoding="utf-8")
    matches = re.findall(r"`seif-protocol-contract:(corpus/[^`]+)`\s*\|\s*`(sha256:[0-9a-f]{64})`", text)
    assert len(matches) == len(CONTRACT_CORPORA)
    expected_paths = {f"corpus/{folder}/index.json" for folder, *_ in CONTRACT_CORPORA}
    assert {rel for rel, _ in matches} == expected_paths
    for rel, expected in matches:
        actual = _sha256(ROOT / rel)
        assert actual == expected, f"corpus digest mismatch for {rel}: expected {expected}, got {actual}"
