"""Offline candidate checks for SEIF default inheritance v1."""
import hashlib
import json
import os
import time
from pathlib import Path

from jsonschema import Draft202012Validator, validators

HERE = Path(__file__).resolve().parent
CORPUS = HERE.parents[1] / "corpus" / "064-default-inheritance"
SCHEMAS = Path(os.environ.get("SEIF_CONTEXT_SCHEMA_DIR", HERE.parents[2] / "seif-schema" / "experiments" / "context-selection"))
MAX_BYTES = 262144
MAX_SAFE_INTEGER = 2**53 - 1


def pairs_no_duplicates(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("R1 duplicate-key")
        result[key] = value
    return result


def reject_constant(value):
    raise ValueError(f"R1 invalid-constant:{value}")


def reject_unsafe_int(value):
    parsed = int(value)
    if abs(parsed) > MAX_SAFE_INTEGER:
        raise ValueError("R1 unsafe-integer")
    return parsed


def read_json(path):
    if path.stat().st_size > MAX_BYTES:
        raise ValueError("R1 size-limit")
    raw = path.read_bytes()
    if len(raw) > MAX_BYTES:
        raise ValueError("R1 size-limit")
    return json.loads(raw.decode("utf-8"), object_pairs_hook=pairs_no_duplicates,
                      parse_constant=reject_constant, parse_int=reject_unsafe_int)


def jcs(value):
    # The project helper implements RFC 8785 and rejects values outside its interoperable domain.
    from seif_protocol_contract.evidence_frame_v1 import canonical_json
    return canonical_json(value)


def sha(value):
    return "sha256:" + hashlib.sha256(jcs(value)).hexdigest()


def source(path):
    value = read_json(path)
    if len(jcs(value)) > MAX_BYTES:
        raise ValueError("R1 size-limit")
    return value


def make_validator():
    schema = read_json(SCHEMAS / "default-inheritance-v1.schema.json")
    Draft202012Validator.check_schema(schema)
    strict = Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _, value: type(value) is int and abs(value) <= MAX_SAFE_INTEGER)
    return validators.extend(Draft202012Validator, type_checker=strict)(schema)


def validate_case(case):
    doc = case["document"]
    if len(jcs(doc)) > MAX_BYTES:
        raise ValueError("R1 size-limit")
    try:
        make_validator().validate(doc)
    except Exception as exc:
        raise ValueError("R5 schema-invalid") from exc
    registry = case.get("source_registry", [])
    if not isinstance(registry, list):
        raise ValueError("R1 source-registry-shape")

    def resolve(ref, version, digest):
        exact = [entry for entry in registry if entry.get("ref") == ref]
        if len(exact) > 1:
            raise ValueError("R1 duplicate-source-identity")
        if not exact:
            # Distinguish a ref-id mismatch from a genuinely unavailable source when
            # the fixture registry has the same pinned bytes under another identity.
            for entry in registry:
                other_ref = entry.get("ref", {})
                if (other_ref.get("kind") == ref.get("kind") and
                        entry.get("version") == version):
                    other_value = source(CORPUS / entry["file"])
                    if sha(other_value) == digest:
                        raise ValueError("R2 source-identity-mismatch")
            raise ValueError("R5 unavailable-source")
        entry = exact[0]
        if entry.get("version") != version:
            raise ValueError("R2 source-version")
        value = source(CORPUS / entry["file"])
        if sha(value) != digest:
            raise ValueError("R2 digest-mismatch")
        return value

    defaults = doc["defaults_source"]
    collection = resolve(defaults["ref"], defaults["version"], defaults["digest"])
    if collection["id"] != defaults["ref"]["id"] or collection["version"] != defaults["version"]:
        raise ValueError("R2 source-identity")
    if sha(collection) != defaults["digest"] or collection["items"] != defaults["items"]:
        raise ValueError("R2 digest-or-items")
    known = {"seif-executor", "search"}
    for item in defaults["items"]:
        if item["ref"]["kind"] == "tool" and item["ref"]["id"] not in known:
            raise ValueError("R3 unknown-tool")
    policies = {}
    policy_schema = read_json(SCHEMAS / "context-policy.schema.json")
    Draft202012Validator.check_schema(policy_schema)
    policy_validator = Draft202012Validator(policy_schema)
    effective_items = defaults["items"]
    effective_policy = None
    for index, layer in enumerate(doc["layers"]):
        parent_items = effective_items
        parent_policy = effective_policy
        if "default_items" in layer:
            allowed = layer["default_items"]
            if any(item not in effective_items for item in allowed):
                raise ValueError("R3 default-expansion")
            effective_items = [item for item in effective_items if item in allowed]
        ref = layer.get("context_policy")
        if ref:
            policy = resolve(ref["ref"], ref["version"], ref["digest"])
            try:
                policy_validator.validate(policy)
            except Exception as exc:
                raise ValueError("R5 malformed-policy") from exc
            if effective_policy is not None:
                parent_verbs = effective_policy["verbs"]
                if not set(policy["verbs"]).issubset(parent_verbs):
                    raise ValueError("R4 verb-expansion")
                merged = {}
                for verb in policy["verbs"]:
                    child, parent = policy["verbs"][verb], parent_verbs[verb]
                    merged[verb] = {
                        "expand": child["expand"] and parent["expand"],
                        "budget": min(child["budget"], parent["budget"]),
                        "max_age_seconds": min(child["max_age_seconds"], parent["max_age_seconds"]),
                        "min_relevance": max(child["min_relevance"], parent["min_relevance"]),
                        "layer_limits": {name: min(child["layer_limits"].get(name, 2**53-1), parent["layer_limits"].get(name, 2**53-1)) for name in set(child["layer_limits"]) | set(parent["layer_limits"])},
                        "required_layers": sorted(set(child["required_layers"]) | set(parent["required_layers"]), key=lambda x: x.encode("utf-8")),
                    }
                effective_policy = {"verbs": merged}
            else:
                effective_policy = {"verbs": policy["verbs"]}
        # Check every descendant after both axes are resolved, even when policy
        # is omitted at this tier.
        if index > 1 and len(effective_items) == len(parent_items) and effective_policy == parent_policy:
            raise ValueError("R4 non-strict-descendant")
    if effective_policy is None:
        raise ValueError("R5 missing-base-policy")
    return {"defaults": effective_items, "policy": effective_policy}


def test_versioned_vectors_are_deterministic_and_obey_expected_rules():
    index = read_json(CORPUS / "index.json")
    assert index["status"] == "candidate"
    for vector_id in index["vectors"]:
        case = read_json(CORPUS / "vectors" / f"{vector_id}.json")
        try:
            result = validate_case(case)
        except Exception as exc:
            assert case["expected"] != "valid", (vector_id, exc)
            assert case["expected"] in str(exc), (vector_id, case["expected"], exc)
        else:
            assert case["expected"] == "valid", vector_id
            assert result == validate_case(case)
            if vector_id == "valid-narrow":
                rule = result["policy"]["verbs"]["unblock"]
                assert rule["expand"] is False and rule["budget"] == 500
                assert rule["max_age_seconds"] == 600 and rule["min_relevance"] == 0.5
                assert rule["layer_limits"]["memory"] == 2
                assert rule["required_layers"] == ["decision", "invariant"]
                assert len(result["defaults"]) == 1
                assert result["defaults"][0]["ref"]["id"] == "seif-context-cascade"
            if vector_id == "valid-host-policy":
                ref = case["document"]["layers"][1]["context_policy"]["ref"]
                assert ref == {"kind": "context-policy", "id": "host/default-policy"}
                assert result["policy"]["verbs"]["unblock"]["budget"] == 900
                assert "default_items" not in case["document"]["layers"][1]
                assert len(result["defaults"]) == 1
            if vector_id == "valid-product-host-equal":
                layers = case["document"]["layers"]
                assert "default_items" not in layers[1]
                product_ref = layers[0]["context_policy"]["ref"]
                host_ref = layers[1]["context_policy"]["ref"]
                registry = case["source_registry"]
                product_entry = next(e for e in registry if e["ref"] == product_ref)
                host_entry = next(e for e in registry if e["ref"] == host_ref)
                assert source(CORPUS / product_entry["file"])["verbs"] == source(CORPUS / host_entry["file"])["verbs"]
            if vector_id == "valid-jcs-whitespace":
                entry = next(e for e in case["source_registry"] if e["ref"]["id"] == "product/default-policy")
                raw = (CORPUS / entry["file"]).read_bytes()
                value = source(CORPUS / entry["file"])
                assert hashlib.sha256(raw).hexdigest() != case["document"]["layers"][0]["context_policy"]["digest"].removeprefix("sha256:")
                assert sha(value) == case["document"]["layers"][0]["context_policy"]["digest"]


def test_schema_rejects_wrong_layer_order_and_unknown_fields():
    case = read_json(CORPUS / "vectors/valid-inherit.json")
    doc = case["document"]
    doc["layers"][0], doc["layers"][1] = doc["layers"][1], doc["layers"][0]
    assert list(make_validator().iter_errors(doc))
    doc = read_json(CORPUS / "vectors/valid-inherit.json")["document"]
    doc["unexpected"] = True
    assert list(make_validator().iter_errors(doc))


def test_reader_rejects_duplicate_keys_and_unsafe_integers(tmp_path):
    duplicate = tmp_path / "duplicate.json"
    duplicate.write_text('{"a":1,"a":2}')
    try:
        read_json(duplicate)
    except ValueError as exc:
        assert "R1" in str(exc)
    else:
        raise AssertionError("duplicate key accepted")
    unsafe = tmp_path / "unsafe.json"
    unsafe.write_text('{"a":9007199254740992}')
    try:
        read_json(unsafe)
    except ValueError as exc:
        assert "R1" in str(exc)
    else:
        raise AssertionError("unsafe integer accepted")


def test_large_performance_vector_under_one_cpu_second():
    case = read_json(CORPUS / "vectors/performance-200kb.json")
    doc_bytes = jcs(case["document"])
    assert 180_000 <= len(doc_bytes) <= MAX_BYTES
    validator = make_validator()
    # Warm the validator before timing. process_time measures work performed by
    # this process and excludes scheduler delays from concurrent test/daemon load.
    validator.validate(case["document"])
    start = time.process_time()
    validator.validate(case["document"])
    assert time.process_time() - start < 1.0
