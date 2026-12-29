"""Independent contract test for corpus 062, with no network or producer code."""
from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus/062-spatial-profile"
SCHEMA_ROOT = ROOT.parent / "seif-schema/experiments/spatial-profile"
PERSPECTIVE_ROOT = ROOT.parent / "seif-schema/experiments/perspective"
GRAPH_ROOT = ROOT.parent / "seif-schema/experiments/environment-graph"
SPEC = ROOT.parent / "seif-protocol/spec/core/spatial-profile.md"
INDEX = json.loads((CORPUS / "index.json").read_text(encoding="utf-8"))
CASES = INDEX["cases"]
WIRE = {
    "spatial": "spatial-profile-v1.schema.json",
    "context": "context-entry-v1.schema.json",
    "lineage": "session-lineage-v1.schema.json",
}


def jcs(value):
    # All corpus values use the interoperable JSON subset, for which this is JCS.
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":"), allow_nan=False)


def digest(value):
    return "sha256:" + hashlib.sha256(jcs(value).encode("utf-8")).hexdigest()


def strict_read(path):
    findings = []

    def pairs(entries):
        values = {}
        for key, item in entries:
            if key in values:
                findings.append(f"duplicate:{key}")
            values[key] = item
        return values

    raw = path.read_bytes()
    if raw.startswith(b"\xef\xbb\xbf"):
        findings.append("BOM")
    try:
        value = json.loads(raw.decode("utf-8"), object_pairs_hook=pairs, parse_constant=lambda x: findings.append(x))
    except (UnicodeDecodeError, json.JSONDecodeError):
        return None, findings or ["invalid-json"]
    return value, findings


class Schemas:
    def __init__(self):
        import jsonschema
        from referencing import Registry, Resource

        roots = (SCHEMA_ROOT, PERSPECTIVE_ROOT, GRAPH_ROOT)
        if not all(p.is_dir() for p in roots):
            pytest.skip("candidate schema checkouts unavailable")
        documents = [json.loads(p.read_text(encoding="utf-8")) for root in roots for p in sorted(root.glob("*.schema.json"))]
        registry = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in documents)
        self.validators = {}
        for fmt, filename in WIRE.items():
            schema = json.loads((SCHEMA_ROOT / filename).read_text(encoding="utf-8"))
            self.validators[fmt] = jsonschema.Draft202012Validator(schema, registry=registry)

    def valid(self, fmt, value):
        return self.validators[fmt].is_valid(value)


_SCHEMAS = None


def schemas():
    global _SCHEMAS
    if _SCHEMAS is None:
        _SCHEMAS = Schemas()
    return _SCHEMAS


def ref_key(value):
    return value["kind"], value["id"]


def ref_in_subtree(root, target):
    if root == target:
        return True
    # Resource ids in the candidate graph use the containing workspace/lite id
    # as the prefix for descendants. The explicit vectors exercise this local
    # containment relation without loading producer or graph code.
    if root[0] in {"workspace", "lite"} and target[1].startswith(root[1] + "/"):
        return True
    return False


def anchor_key(value):
    if value == "host":
        return "host"
    kind, ident = value.split(":", 1)
    return kind, ident


def scope_contains(scope, anchor):
    if "rule" in scope:
        return True
    target = anchor_key(anchor)
    for item in scope["refs"]:
        root = ref_key(item)
        if root == target:
            return True
        # A lite task is a descendant of its containing workspace in the local graph.
        if target != "host" and target[0] == "lite" and root == ("workspace", "plain-b"):
            return True
    return False


def strings(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for key, item in value.items():
            yield key
            yield from strings(item)
    elif isinstance(value, list):
        for item in value:
            yield from strings(item)


def unsafe_string(value):
    for text in strings(value):
        if text.startswith(("/", "~")) or re.match(r"^[A-Za-z]:[/\\]", text):
            return True
        lowered = text.lower()
        if "sk-live-" in text or "bearer " in lowered or "password=" in lowered or "token secret" in lowered:
            return True
    return False


def classification_rank(value):
    return {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2}[value]


def spatial_rules(doc):
    out = set()
    if not scope_contains(doc["scope"], doc["anchor"]["ref"]):
        out.add("S2")
    for grant in doc["grants"]:
        granted_by = ref_key(grant["granted_by"])
        if grant["granted_by"] == grant["subject"]:
            out.add("S4")
        for ref in grant["scope"].get("refs", []):
            if not ref_in_subtree(granted_by, ref_key(ref)):
                out.add("S17")
        if ref_key(grant["source"]["ref"]) != granted_by:
            out.add("S17")
    if doc["anchor"]["ref"] == "host" and doc["trust_basis"]["kind"] != "os-user-access":
        out.add("S8")
    for group in doc["inventory"].values():
        for item in group:
            if not item["observed"] and item["running"] != "UNKNOWN":
                out.add("S7")
    if unsafe_string(doc):
        out.add("S16")
    return out


def governing_items(doc):
    for values in doc["governing"].values():
        yield from values


def context_rules(doc):
    out = set()
    ceiling = classification_rank(doc["classification_ceiling"])
    delivered = {ref_key(item["ref"]) for item in governing_items(doc)}
    for item in governing_items(doc):
        if classification_rank(item["classification"]) > ceiling:
            out.add("S5")
    for item in doc["excluded"]["classification"]:
        if ref_key(item["ref"]) in delivered:
            out.add("S5")
    for skill in doc["governing"].get("skills", []):
        if skill["inclusion_reason"] != "production_label":
            out.add("S18")
    for skill in doc["excluded"].get("skills", []):
        if skill["reason"] != "not_production":
            out.add("S18")
    for explanation in doc["explanation"]:
        chain = explanation["chain"]
        stages = [chain[name] for name in ("available", "eligible", "required", "selected", "ordered", "delivered")]
        if any(not stages[i] and any(stages[i + 1 :]) for i in range(len(stages))):
            out.add("S9")
    if unsafe_string(doc):
        out.add("S16")
    return out


def lineage_rules(doc):
    out = set()
    check = doc["scope_check"]
    contained = scope_contains(check["parent_scope"], check["child_anchor"])
    if check["result"] == "contained" and not contained:
        out.add("S12")
    family = doc["context_family"]
    petal_sets = [set(ref_key(item) for item in petal["items"]) for petal in family["petals"]]
    measured = all(left.isdisjoint(right) for i, left in enumerate(petal_sets) for right in petal_sets[i + 1 :])
    if family["is_sunflower"] != measured:
        out.add("S14")
    if unsafe_string(doc):
        out.add("S16")
    return out


def semantic(fmt, value):
    return {"spatial": spatial_rules, "context": context_rules, "lineage": lineage_rules}[fmt](value)


def check(case):
    value, findings = strict_read(CORPUS / case["path"])
    codes = {"Q1"} if findings else set()
    if value is not None and not schemas().valid(case["format"], value):
        codes.add("SCHEMA")
    elif value is not None:
        codes |= semantic(case["format"], value)
    return codes


VALID = [case for case in CASES if case["valid"]]
INVALID = [case for case in CASES if not case["valid"]]


def test_metadata_and_counts():
    assert INDEX["protocol"] == "SEIF-SPATIAL-PROFILE-v1"
    assert INDEX["status"] == "candidate"
    assert INDEX["outside_conformance_baseline"] is True
    assert INDEX["license"] == "CC0-1.0"
    assert len(VALID) >= 10
    assert len(INVALID) >= 15
    assert {case["format"] for case in CASES} == {"spatial", "context", "lineage"}


def test_lineage_measures_are_optional_and_inferred():
    measured = next(case for case in CASES if case["id"] == "two-children-with-measures")
    value, findings = strict_read(CORPUS / measured["path"])
    assert not findings
    measures = value["context_family"]["measures"]
    assert set(measures) == {"mean_width", "incremental_cost", "dimensions", "method", "epistemic"}
    assert measures["dimensions"] == ["logical-distance-from-anchor", "encoded-category"]
    assert measures["epistemic"] == "INFERRED"
    assert schemas().valid("lineage", value)

    unmeasured = next(case for case in CASES if case["id"] == "two-children-sunflower")
    value, findings = strict_read(CORPUS / unmeasured["path"])
    assert not findings
    assert schemas().valid("lineage", value), "measures must remain optional"

    invalid = next(case for case in CASES if case["id"] == "measures-without-method")
    value, findings = strict_read(CORPUS / invalid["path"])
    assert not findings
    assert not schemas().valid("lineage", value)


def test_every_json_file_is_indexed():
    on_disk = {str(path.relative_to(CORPUS)) for path in CORPUS.rglob("*.json") if path.name != "index.json"}
    assert on_disk == {case["path"] for case in CASES}


def test_valid_vectors_and_digests():
    for case in VALID:
        value, findings = strict_read(CORPUS / case["path"])
        assert not findings, case["id"]
        assert schemas().valid(case["format"], value), case["id"]
        assert check(case) == set(), case["id"]
        assert case["digest"] == digest(value), case["id"]


@pytest.mark.parametrize("case", INVALID, ids=lambda case: case["id"])
def test_invalid_vectors_have_the_declared_rule_code(case):
    assert check(case) == set(case["rules"]), case["note"]


def test_schema_cases_are_refused_by_schema_alone():
    for case in (case for case in INVALID if case["rules"] == ["SCHEMA"]):
        value, findings = strict_read(CORPUS / case["path"])
        assert not findings
        assert not schemas().valid(case["format"], value), case["id"]


def test_each_semantic_rule_has_a_vector():
    covered = set().union(*(set(case["rules"]) for case in INVALID))
    assert {"S2", "S4", "S5", "S7", "S8", "S9", "S12", "S14", "S16", "S17", "S18", "SCHEMA"} <= covered


def test_spec_and_registry_name_the_three_formats_and_rules():
    text = SPEC.read_text(encoding="utf-8")
    for name in ("seif.spatial-profile.v1", "seif.context-entry.v1", "seif.session-lineage.v1"):
        assert name in text
    for number in range(1, 19):
        assert f"**S{number} ·" in text
    registry = json.loads((SCHEMA_ROOT / "registry.json").read_text(encoding="utf-8"))
    assert set(registry["wire_schemas"]) == {"seif.spatial-profile.v1", "seif.context-entry.v1", "seif.session-lineage.v1"}


def test_inventory_declaration_does_not_make_a_process_run():
    vector = next(case for case in VALID if case["id"] == "plain-b-workspace")
    value, _ = strict_read(CORPUS / vector["path"])
    assert all(item["running"] == "UNKNOWN" for group in value["inventory"].values() for item in group if not item["observed"])


def test_sunflower_true_and_false_vectors_are_explicit_measurements():
    true = next(case for case in VALID if case["id"] == "two-children-sunflower")
    false = next(case for case in VALID if case["id"] == "two-children-not-sunflower")
    for case, expected in ((true, True), (false, False)):
        value, _ = strict_read(CORPUS / case["path"])
        assert value["context_family"]["is_sunflower"] is expected
        assert value["context_family"]["epistemic"] == "INFERRED"
