"""Frozen offline delivery receipt vectors and parity with the Evidence/log contracts."""

from __future__ import annotations

import base64
import hashlib
import json
import re
from copy import deepcopy
from dataclasses import asdict
from pathlib import Path

import pytest

pytest.importorskip("cryptography")

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from seif_protocol_contract import delivery_receipt_v1 as receipt
from seif_protocol_contract import evidence_frame_v1 as evidence
from seif_protocol_contract import inclusion_proof_v1 as log

ROOT = Path(__file__).resolve().parents[1]
CORPUS_PATH = ROOT / "corpus/056-delivery-receipt-v1.json"
CORPUS = json.loads(CORPUS_PATH.read_text(encoding="utf-8"))
CASES = [case for vector in CORPUS["vectors"] for case in vector["cases"]]
REPLAY = CORPUS["replay"]
BUILD = REPLAY["build"]
POLICY = REPLAY["policy"]
INPUTS = REPLAY["inputs"]


def decode(value):
    return base64.b64decode(value, validate=True)


def _test_key(label):
    seed = hashlib.sha256(("delivery-receipt-v1 test key: " + label).encode()).digest()
    return Ed25519PrivateKey.from_private_bytes(seed)


def public_key(label):
    return _test_key(label).public_key().public_bytes_raw()


def replay_selector(build, inputs, policy):
    """Deterministic fixture profile with a one-unit cost per admitted occurrence."""
    assert inputs["profile"] == policy["profile"]
    order = {ref: i for i, ref in enumerate(inputs["tie_break"])}
    admitted = sorted(
        (row for row in build["manifest"]["definition"]["materials"] if row["scope"] == "admitted"),
        key=lambda row: order[row["ref"]],
    )
    included, excluded = [], []
    for i, row in enumerate(admitted):
        selected = i < inputs["budget"]
        rule = "selected" if selected else "excluded"
        decision = {
            "ref": row["ref"],
            "material_digest": row["digest"],
            "rule_ref": policy[rule + "_rule"],
            "reason": policy[rule + "_reason"],
        }
        if selected:
            if "asset" in row:
                decision["asset"] = row["asset"]
            included.append(decision)
        else:
            excluded.append(decision)
    return included, sorted(excluded, key=lambda row: row["ref"].encode())


def reproduce_part(part):
    witness = REPLAY["derivations"].get(part["ref"])
    if witness is None:
        return None
    material = witness["material_digest"]
    if witness["asset"] != part["asset"] or material != part.get("material_digest"):
        raise ValueError("witness for a different asset or material")
    index = {row["digest"]: row for row in BUILD["manifest"]["definition"]["materials"]}
    dependencies = witness.get("dependencies", [])
    for pin in [witness, *dependencies]:
        if pin["asset"] != index[pin["material_digest"]]["asset"]:
            raise ValueError("unbound witness material")
    text = BUILD["materials"][material]
    if witness["renderer"] == "fixture-literal/1":
        return text.encode("utf-8")
    assert witness["renderer"] == "fixture-template/1"
    variables = dict(witness["inputs"])
    variables.update({pin["name"]: BUILD["materials"][pin["material_digest"]] for pin in dependencies})
    value = re.sub(r"\{\{([a-z]+)\}\}", lambda match: variables[match[1]], text)
    return evidence.canonical_json(value)


def make_package(frame_name, attachment_name):
    package = {"protocol": CORPUS["package_protocol"], "frame": CORPUS["frames"][frame_name]["frame"]}
    if attachment_name is not None:
        package["inclusion"] = CORPUS["inclusions"][attachment_name]["attachment"]
    return package


def sign_test_core(frame_name, core):
    package = deepcopy(make_package(frame_name, None))
    frame = package["frame"]
    frame["evidence"]["content"] = evidence.canonical_json(core).decode()
    canonical_hash = hashlib.sha256(evidence.canonical_preimage(frame["evidence"])).digest()
    frame.update(canonical_hash=canonical_hash.hex(), evidence_id="ev_" + canonical_hash.hex()[:16],
                 signature=_test_key("emitter").sign(canonical_hash).hex())
    return package


def verify(case, *, build=BUILD, package=None):
    trust = CORPUS["trusted_emitter"]
    scope = (trust["workspace_id"], trust["driver"], trust["emitter_id"])
    capture = CORPUS["payloads"].get(case["payload"])
    return receipt.verify_receipt(
        package if package is not None else make_package(case["frame"], case["inclusion"]),
        build=build, inputs=INPUTS, policy=POLICY,
        payload=decode(capture["bytes_b64"]) if capture else None,
        emitters={scope: [public_key(trust["key"])]}, log_keys=[public_key(case["log_trust"])],
        selectors={"fixture-budget/1": replay_selector},
        derive_part=reproduce_part if case["witness"] == "available" else None,
    )


def core_for(frame_name):
    return receipt.parse_json(CORPUS["frames"][frame_name]["frame"]["evidence"]["content"])


@pytest.mark.parametrize("case", CASES, ids=[case["id"] for case in CASES])
def test_vector_verdicts(case):
    actual = verify(case)
    states = {name: [check["state"], check["reason"]] for name, check in asdict(actual).items()}
    assert {**states, "exit_code": actual.exit_code} == case["expected"]


def test_frozen_canonical_preimages_and_test_keys():
    for label, key_b64 in CORPUS["public_keys_b64"].items():
        assert public_key(label) == decode(key_b64)
    for field, value in (("build_definition", BUILD["manifest"]["definition"]),
                         ("inputs", INPUTS), ("policy", POLICY)):
        assert evidence.canonical_json(value) == decode(REPLAY[field + "_b64"])
    for name, fixture in CORPUS["frames"].items():
        frame = fixture["frame"]
        canonical = fixture["canonical"]
        core = core_for(name)
        evidence_preimage = evidence.canonical_preimage(frame["evidence"])
        assert evidence.canonical_json(core) == decode(canonical["core_b64"])
        assert evidence.canonical_json(core["selection"]) == decode(canonical["selection_b64"])
        assert evidence_preimage == decode(canonical["evidence_preimage_b64"])
        assert evidence.canonical_json(frame) == decode(canonical["frame_b64"])
        assert receipt.digest_json(frame) == canonical["frame_digest"]
        original = CORPUS["frames"]["complete"]["frame"] if name == "tampered-call-id" else frame
        key = _test_key(fixture["signing_key_fixture"])
        assert key.sign(bytes.fromhex(original["canonical_hash"])).hex() == frame["signature"]
    for name, fixture in CORPUS["inclusions"].items():
        attachment = fixture["attachment"]
        canonical = fixture["canonical"]
        proof = attachment["proof"]
        preimage = receipt.log_entry_bytes(attachment["entry"])
        assert preimage == decode(canonical["entry_b64"])
        entry_hash = hashlib.sha256(preimage).digest()
        assert entry_hash.hex() == canonical["entry_hash"]
        leaf_hash = hashlib.sha256(b"\x00" + entry_hash).hexdigest()
        assert leaf_hash == canonical["leaf_hash"]
        expected_root = canonical["signed_root_hash"]
        sth = log.canonical_sth_payload(proof["tree_size"], expected_root, proof["tree_head_signed_at"])
        assert sth == decode(canonical["signed_tree_head_b64"])
        assert _test_key("log").sign(decode(canonical["signed_tree_head_b64"])) == decode(proof["tree_head_signature"])
        if name in CORPUS["frames"] or name == "reanchored":
            assert log.reconstruct_tree_head_hash(
                leaf_hash, proof["leaf_index"], proof["audit_path"]
            ) == expected_root


def _go_v1_root(leaf_hash, leaf_index, audit_path):
    # seif-cli/internal/protocol/inclusion_proof_v1.go:112 checks the current
    # index bit, then consumes one sibling and shifts the index (line 121).
    root = bytes.fromhex(leaf_hash)
    for level, step in enumerate(audit_path):
        is_left_sibling = (leaf_index >> level) & 1
        if step["side"] != ("L" if is_left_sibling else "R"):
            raise ValueError("audit path side mismatch")
        sibling = bytes.fromhex(step["sibling_hash"])
        pair = sibling + root if is_left_sibling else root + sibling
        root = hashlib.sha256(b"\x01" + pair).digest()
    return root.hex()


def _v1_verdict(proof, leaf_hash, reconstruct):
    # Go VerifyInclusionProofV1, lines 182–238. Receipt-level bindings and
    # trust are exercised independently by the corpus verdict tests.
    if proof["protocol"] != log.PROTOCOL_ID:
        return "INVALID"
    if proof["status"] == "pending":
        return "PENDING"
    if proof["status"] != "anchored":
        return "INVALID"
    try:
        root = reconstruct(leaf_hash, proof["leaf_index"], proof["audit_path"])
        sth = log.canonical_sth_payload(proof["tree_size"], root, proof["tree_head_signed_at"])
        public_key = Ed25519PublicKey.from_public_bytes(decode(proof["tree_head_pubkey_b64"]))
        public_key.verify(decode(proof["tree_head_signature"]), sth)
    except (InvalidSignature, ValueError):
        return "INVALID"
    return "VERIFIED"


@pytest.mark.parametrize("name", CORPUS["inclusions"])
def test_proof_verdict_matches_python_and_go_v1(name):
    fixture = CORPUS["inclusions"][name]
    proof = fixture["attachment"]["proof"]
    leaf_hash = fixture["canonical"]["leaf_hash"]
    expected = {
        "pending": "PENDING",
        "other-proof-only": "INVALID",
        "wrong-path": "INVALID",
        "wrong-log-key": "INVALID",
        "wrong-index": "INVALID",
    }.get(name, "VERIFIED")
    assert _v1_verdict(proof, leaf_hash, log.reconstruct_tree_head_hash) == expected
    assert _v1_verdict(proof, leaf_hash, _go_v1_root) == expected


def test_corpus_is_pinned_as_a_candidate():
    manifest = json.loads((CORPUS_PATH.parent / "protocol-conformance-manifest-v0.1.json").read_bytes())
    entry, = [entry for entry in manifest["entries"] if entry["id"] == CORPUS["name"]]
    assert ROOT / entry["path"] == CORPUS_PATH
    assert entry["sha256"] == hashlib.sha256(CORPUS_PATH.read_bytes()).hexdigest()
    assert not entry["in_first_baseline"]


@pytest.mark.parametrize("fixture_path", sorted((ROOT / "tests/fixtures/golden/fixtures").glob("*.json")))
def test_reuses_evidence_hash_and_signature_contract(fixture_path):
    fixture = json.loads(fixture_path.read_text(encoding="utf-8"))
    expected = fixture["expected"]
    frame = {
        "protocol": evidence.PROTOCOL_ID, "evidence": fixture["evidence"],
        "evidence_id": "ev_" + expected["canonical_hash"][:16],
        **{name: expected[name] for name in ("canonical_hash", "signature", "signature_public_key")},
    }
    assert evidence.verify_frame(frame).hex() == expected["canonical_hash"]


def test_receipt_preserves_exact_boundary_bytes():
    expected_hashes = {
        "compact": "77667112c6ee9d790a46409d367a920412bdcdba6ef1024be77d8ef11b006643",
        "spaced": "49d41f3eec64780904b902a35edefd4ac96e21b4d55a58df89458d92e6dfcfc7",
    }
    captures = []
    for name, expected in expected_hashes.items():
        captured = CORPUS["payloads"][name]
        raw = decode(captured["bytes_b64"])
        assert hashlib.sha256(raw).hexdigest() == captured["sha256"] == expected
        captures.append(raw)
    assert receipt.parse_json(captures[0]) == receipt.parse_json(captures[1])
    assert captures[0] != captures[1]


def test_asset_pins_and_retry_identity():
    complete, dynamic, retry = (core_for(name) for name in ("complete", "dynamic", "retry"))
    assert complete["selection"] == dynamic["selection"]
    selected = {row["ref"] for row in dynamic["selection"]["materials"]}
    parts = {part["origin"]: part for part in dynamic["delivery"]["parts"]}
    assert selected == {"main", "skill"}
    assert parts["on_demand"]["ref"] not in selected
    assert parts["provider"]["ref"] not in selected
    assert parts["provider"]["provider_id"] == "fixture-provider"
    labeled = REPLAY["promotion"]
    assert parts["on_demand"]["asset"]["version_digest"] == labeled["before"] != labeled["after"]
    promoted = dict(BUILD, active_labels={labeled["label"]: labeled["after"]})
    case = next(case for case in CASES if case["id"] == "dynamic")
    assert verify(case, build=promoted) == verify(case)
    assert complete["call_id"] != retry["call_id"]
    assert retry["attempt"] == complete["attempt"] + 1
    assert retry["delivery"]["payload_digest"] == complete["delivery"]["payload_digest"]
    frames = CORPUS["frames"]
    assert frames["complete"]["frame"]["evidence_id"] != frames["retry"]["frame"]["evidence_id"]
    assert frames["complete"]["canonical"]["frame_digest"] != frames["retry"]["canonical"]["frame_digest"]


@pytest.mark.parametrize("remove_pin", [True, False], ids=["missing-pin", "different-pin"])
def test_runtime_limits_requires_its_build_asset_pin(remove_pin):
    core = core_for("dynamic")
    part = next(part for part in core["delivery"]["parts"] if part["ref"] == "runtime-limits")
    if remove_pin:
        del part["asset"]
    else:
        part["asset"]["version_digest"] = REPLAY["promotion"]["after"]
    case = next(case for case in CASES if case["id"] == "dynamic")
    actual = verify(case, package=sign_test_core("dynamic", core))
    assert actual.signature.state == actual.selection.state == actual.delivery.state == "verified"
    assert actual.asset_bindings == receipt.Check("invalid", "delivery_asset_mismatch")


def test_replay_build_is_a_build_the_context_engine_accepts():
    """The vector's Build must pass the checks of the engine's loader (build.mjs requireMaterialIndex, trust.mjs
    verifyArtifact), not only the receipt verifier's: a Build with asset pins declares material-index/2."""
    manifest = BUILD["manifest"]
    definition = manifest["definition"]
    assert manifest["schema"] == "seif-context-workstation.context-build.v1"
    assert manifest["digest"] == receipt.digest_json(definition)
    assert manifest["buildRef"] == f"{manifest['name']}@{manifest['version']}"
    assert manifest["name"] == definition["name"] and manifest["runtimeContract"] == definition["runtimeContract"]
    pinned = [row for row in definition["materials"] if "asset" in row]
    assert pinned, "the vector is about asset pins"
    assert definition["materialIndexProfile"] == "material-index/2"
    for row in pinned:
        assert sorted(row["asset"]) == ["asset_id", "kind", "part", "version_digest"]
        assert row["asset"]["kind"] in ("skill", "prompt") and row["asset"]["part"]
    assert {row["digest"] for row in definition["materials"]} == set(BUILD["materials"])
    for digest, text in BUILD["materials"].items():
        assert digest == "sha256:" + hashlib.sha256(text.encode()).hexdigest()


def test_legacy_build_materials_can_replay_without_claiming_asset_lineage():
    build = deepcopy(BUILD)
    definition = build["manifest"]["definition"]
    for row in definition["materials"]:
        row.pop("asset")
    build["manifest"]["digest"] = build_digest = receipt.digest_json(definition)
    core = core_for("complete")
    core["build_digest"] = core["selection"]["build_digest"] = build_digest
    for row in core["selection"]["materials"] + core["delivery"]["parts"]:
        row.pop("asset")
    core["selection_digest"] = receipt.digest_json(core["selection"])
    actual = verify(CASES[0], build=build, package=sign_test_core("complete", core))
    assert actual.signature.state == actual.selection.state == actual.delivery.state == "verified"
    assert actual.asset_bindings == receipt.Check("unverified", "asset_lineage_unknown")


def test_detaching_and_reanchoring_preserve_frame_bytes():
    packages = [make_package("complete", name) for name in (None, "complete", "reanchored")]
    assert len({receipt.digest_json(package["frame"]) for package in packages}) == 1
    assert packages[1]["inclusion"]["proof"]["tree_size"] != packages[2]["inclusion"]["proof"]["tree_size"]
    assert packages[1]["inclusion"]["entry_id"] != packages[2]["inclusion"]["entry_id"]


def test_json_canonicalization_preserves_jcs_order_and_number_shape():
    data = {"\ue000": 1e-7, "\U0001f600": 1e-6, "a": [9007199254740991.0, -0.0]}
    canonical = evidence.canonical_json(data)
    assert canonical == '{"a":[9007199254740991,0],"😀":0.000001,"\ue000":1e-7}'.encode()
    assert receipt.parse_json(canonical) == data
    assert evidence.canonical_json(receipt.parse_json(canonical)) == canonical
    with pytest.raises(ValueError, match="duplicate"):
        receipt.parse_json('{"x":1,"x":2}')


@pytest.mark.parametrize("number", [1e20, 100000000000000000000])
def test_out_of_profile_number_rejected_on_parse_and_encode(number):
    with pytest.raises(ValueError, match="outside interoperable range"):
        receipt.parse_json(f'{{"x":{number}}}')
    with pytest.raises(ValueError, match="outside interoperable range"):
        evidence.canonical_json({"x": number})


def test_json_number_underflow_rejected():
    with pytest.raises(ValueError, match="underflows to zero"):
        receipt.parse_json('{"x":1e-400}')


def test_candidate_schemas_validate_corpus():
    jsonschema = pytest.importorskip("jsonschema")
    from referencing import Registry, Resource

    schema_root = ROOT.parent / "seif-schema/experiments/delivery-receipt"
    if not schema_root.is_dir():
        pytest.skip("candidate schema checkout unavailable")
    paths = [
        schema_root / "delivery-receipt-v1.schema.json",
        schema_root / "delivery-receipt-package-v1.schema.json",
        ROOT / "docs/schemas/SEIF-INCLUSION-PROOF-v1.json",
    ]
    core, package, proof = (json.loads(path.read_text(encoding="utf-8")) for path in paths)
    registry = Registry().with_resources(
        (schema["$id"], Resource.from_contents(schema)) for schema in (core, package, proof)
    )
    validator_cls = jsonschema.Draft202012Validator
    for schema in (core, package, proof):
        validator_cls.check_schema(schema)
    core_validator = validator_cls(core, registry=registry, format_checker=validator_cls.FORMAT_CHECKER)
    package_validator = validator_cls(package, registry=registry, format_checker=validator_cls.FORMAT_CHECKER)
    for case in CASES:
        package_validator.validate(make_package(case["frame"], case["inclusion"]))
        core_validator.validate(core_for(case["frame"]))

    invalid_core = core_for("unobserved")
    invalid_core["delivery"]["payload_digest"] = core_for("complete")["delivery"]["payload_digest"]
    assert not core_validator.is_valid(invalid_core)
    invalid_core = core_for("complete")
    invalid_core["selection_digest"] += "\n"
    assert not core_validator.is_valid(invalid_core)
    invalid_package = deepcopy(make_package("complete", "complete"))
    del invalid_package["inclusion"]["entry"]["body_ref"]
    assert not package_validator.is_valid(invalid_package)
