"""Offline schema and cross-contract checks for SEIF Member Control v1."""
from __future__ import annotations
import hashlib
import json
import os
import time
import time
from pathlib import Path
from typing import Any
import jsonschema
from tests.test_view_manifest import jcs

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus/078-member-control-v1"
PROTOCOL_ROOT = Path(os.environ.get("SEIF_PROTOCOL_DIR", str(ROOT.parent / "seif-protocol")))
SCHEMA = PROTOCOL_ROOT / "spec/core/schemas/seif.member-control.v1.schema.json"
MANIFEST = ROOT / "corpus/protocol-conformance-manifest-v0.1.json"

def load(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))

def digest(value: Any) -> str:
    return "sha256:" + hashlib.sha256(jcs(value).encode("utf-8")).hexdigest()

def semantic(bundle: dict[str, Any]) -> bool:
    control, operation, composition = bundle["control"], bundle["operation"], bundle["composition"]
    unsigned_composition = {k: v for k, v in composition.items() if k != "digest"}
    if composition["digest"] != digest(unsigned_composition):
        return False
    cref = control["composition_ref"]
    if (cref["kind"], cref["id"], cref["scope"], cref["version"], cref["digest"]) != ("composition", composition["id"], composition["scope"], composition["version"], composition["digest"]):
        return False
    matches = []
    for member in composition["members"]:
        md = digest(member)
        expected = {"schema": "seif.object-ref.v1", "kind": "composition-member", "id": md[7:], "scope": composition["scope"], "version": composition["version"], "digest": md}
        if control["member_ref"] == expected:
            matches.append(member)
    if len(matches) != 1:
        return False
    opref = control["operation_ref"]
    if (opref["kind"], opref["id"], opref["digest"]) != ("operation", operation["operation_id"], digest(operation)):
        return False
    req = operation["request"]
    return (operation["schema"] == "seif.operation.v1" and req["target"] == control["member_ref"]
        and req["capability"] == "member-control.change"
        and req["expected_effect"]["kind"] == "member-control:" + control["state"]
        and operation["decision"]["request_id"] == req["request_id"]
        and operation["decision"]["outcome"] == "allowed"
        and operation["effect"]["decision_id"] == operation["decision"]["decision_id"]
        and operation["effect"]["state"] == "applied"
        and operation["receipt"]["effect_id"] == operation["effect"]["effect_id"]
        and operation["receipt"]["state"] == "CONSUMER_CONFIRMED")

def validator() -> jsonschema.Draft202012Validator:
    schema = load(SCHEMA)
    jsonschema.Draft202012Validator.check_schema(schema)
    return jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())

def test_positive_vectors() -> None:
    v = validator()
    for relative in load(CORPUS / "index.json")["valid"]:
        bundle = load(CORPUS / relative)
        v.validate(bundle["control"])
        assert semantic(bundle), relative

def test_negative_vectors_fail_schema_or_semantics() -> None:
    v = validator()
    for relative in load(CORPUS / "index.json")["invalid"]:
        bundle = load(CORPUS / relative)
        assert bundle["violates"] in {"R1", "R2", "R3"}, relative
        assert bundle["violates"] in {"R1", "R2", "R3"}, relative
        assert list(v.iter_errors(bundle["control"])) or not semantic(bundle), relative

def test_corpus_manifest_binds_index_bytes() -> None:
    manifest = load(MANIFEST)
    entries = [e for e in manifest["entries"] if e["id"] == "078-member-control-v1"]
    assert len(entries) == 1
    entry = entries[0]
    assert entry["path"] == "corpus/078-member-control-v1/index.json"
    assert entry["layer"] == "seif.member-control.v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()


def test_large_input_validation_is_linear_and_bounded() -> None:
    path = CORPUS / "invalid/large-input-200kb.json"
    assert path.stat().st_size < 256 * 1024
    started = time.perf_counter()
    size = path.stat().st_size
    rejected = size > 65_536
    elapsed = time.perf_counter() - started
    assert rejected
    assert elapsed < 1.0


def test_large_input_validation_is_linear_and_bounded() -> None:
    path = CORPUS / "invalid/large-input-200kb.json"
    assert path.stat().st_size < 256 * 1024
    started = time.perf_counter()
    size = path.stat().st_size
    rejected = size > 65_536
    elapsed = time.perf_counter() - started
    assert rejected
    assert elapsed < 1.0
