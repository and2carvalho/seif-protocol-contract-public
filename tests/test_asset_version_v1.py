"""Byte-for-byte candidate asset conformance against corpus 055."""

import json
import unicodedata
from base64 import b64decode
from decimal import getcontext, localcontext
from pathlib import Path

import pytest

from seif_protocol_contract.asset_version_v1 import (
    AssetError,
    AssetHistory,
    TreeEntry,
    dependency_closure,
    directory_version,
    hub_constructors_known,
    jcs_bytes,
    prompt_version,
    resolve_hub_commit,
    restore_directory,
    restore_json_capture,
    sha256,
)
from seif_protocol_contract.envelope_v1 import parse_envelope

CORPUS = json.loads(
    (Path(__file__).resolve().parents[1] / "corpus/055-asset-version-identity.json").read_text(
        encoding="utf-8"
    )
)
CASES = {case["id"]: case for group in ("directories", "prompts") for case in CORPUS[group]}


def tree_entries(entries):
    return [
        TreeEntry(
            node["path"],
            node["type"],
            b64decode(node.get("bytes_base64", "")),
            node.get("executable", False),
            node.get("complete", True),
        )
        for node in entries
    ]


def compute(case):
    data = case["input"]
    if "root_name" in data:
        return directory_version(data["root_name"], tree_entries(data["entries"]))
    return prompt_version(data["profile"], b64decode(data["raw_export_base64"]), data["deps"])


def assert_identity(version, expected):
    assert version.canonical_bytes == b64decode(expected["canonical_manifest_base64"])
    assert version.version_digest == expected["version_digest"]
    assert version.capture_digest == expected["capture_digest"]


@pytest.mark.parametrize("case", CORPUS["directories"], ids=lambda case: case["id"])
def test_directory(case):
    expected = case["expected"]
    if "error" in expected:
        with pytest.raises(AssetError, match=f"^{expected['error']}$"):
            compute(case)
        return

    version = compute(case)
    assert_identity(version, expected)
    assert version.capture == b64decode(expected["capture_base64"])
    blobs = {
        sha256(node.data): node.data
        for node in tree_entries(case["input"]["entries"])
        if node.kind == "file"
    }
    root, restored = restore_directory(version, blobs)
    assert root == expected["native"]["root_name"]
    assert restored == tree_entries(expected["native"]["entries"])
    assert directory_version(root, restored) == version


def test_directory_export_checks_blobs():
    case = CASES["guide-reference"]
    version = compute(case)
    blobs = {
        sha256(node.data): node.data
        for node in tree_entries(case["input"]["entries"])
        if node.kind == "file"
    }
    digest = version.manifest["entries"][1]["digest"]
    blobs[digest] = b"\x00\xfe"
    with pytest.raises(AssetError, match="^invalid_blob$"):
        restore_directory(version, blobs)


def test_directory_requires_the_pinned_unicode_version(monkeypatch):
    assert unicodedata.unidata_version == "15.0.0"
    monkeypatch.setattr(unicodedata, "unidata_version", "16.0.0")
    with pytest.raises(AssetError, match="^unsupported_unicode_version$"):
        compute(CASES["guide-reference"])


@pytest.mark.parametrize("case", CORPUS["prompts"], ids=lambda case: case["id"])
def test_prompt(case):
    expected = case["expected"]
    raw = b64decode(case["input"]["raw_export_base64"])
    if "error" in expected:
        with pytest.raises(AssetError, match=f"^{expected['error']}$"):
            compute(case)
        if "capture_digest" in expected:
            assert restore_json_capture(raw, expected["capture_digest"]) == b64decode(
                expected["native_export_base64"]
            )
        else:
            assert sha256(raw) == expected["raw_input_digest"]
        return

    version = compute(case)
    assert_identity(version, expected)
    assert list(version.requires_review) == expected["requires_review"]
    exported = restore_json_capture(version.capture, expected["capture_digest"])
    assert exported == b64decode(expected["native_export_base64"])
    assert prompt_version(case["input"]["profile"], exported, case["input"]["deps"]) == version
    with pytest.raises(AssetError, match="^invalid_capture$"):
        restore_json_capture(exported + b" ", expected["capture_digest"])


@pytest.mark.parametrize("relation", CORPUS["relations"], ids=lambda case: case["right"])
def test_identity_relationships(relation):
    left = compute(CASES[relation["left"]])
    right = compute(CASES[relation["right"]])
    assert (left.version_digest == right.version_digest) == relation["same_version"]
    assert (left.capture_digest == right.capture_digest) == relation["same_capture"]


def test_approved_directory_digest_values():
    assert compute(CASES["guide-reference"]).version_digest == (
        "sha256:fe65a2c376f0a618eef34509d2c5046c95239b5ad4c8f205572f2365635f6610"
    )
    assert compute(CASES["guide-changed-auxiliary"]).version_digest == (
        "sha256:983d15b94bff4863dfa41a6cba0291d3a124412058f33de53ab80e20c0b1b362"
    )


def test_jcs_number_boundaries():
    assert jcs_bytes([1e-7, 1e-6, -0.0, 1e20, 1e21, 5e-324, 1.0000000000000001e23]) == (
        b"[1e-7,0.000001,0,100000000000000000000,1e+21,5e-324,1.0000000000000001e+23]"
    )


def test_prompt_digest_is_independent_of_decimal_precision():
    raw = (
        b'{"type":"text","prompt":"hello","version":1,'
        b'"config":{"temperature":0.123456789,"penalty":0.000000123456789}}'
    )
    expected = (
        b'{"definition":{"config":{"penalty":1.23456789e-7,"temperature":0.123456789},'
        b'"prompt":"hello","type":"text"},"deps":[],"profile":"langfuse-prompt/1",'
        b'"protocol":"SEIF-PROMPT-v1"}'
    )
    with localcontext():
        for precision in (28, 6):
            getcontext().prec = precision
            version = prompt_version("langfuse-prompt/1", raw, [])
            assert version.canonical_bytes == expected
            assert version.version_digest == sha256(expected)


@pytest.mark.parametrize(
    "case", CORPUS["hub_resolution"]["cases"], ids=lambda case: case["selector"][:9]
)
def test_hub_commit_resolution(case):
    commits = CORPUS["hub_resolution"]["commits"]
    expected = case["expected"]
    if "error" in expected:
        with pytest.raises(AssetError, match=f"^{expected['error']}$"):
            resolve_hub_commit(case["selector"], commits)
    else:
        assert resolve_hub_commit(case["selector"], commits) == expected["revision"]


def test_hub_tag_move_preserves_first_capture_and_unknown_constructor():
    hub = CORPUS["hub_resolution"]
    by_revision = {}
    tag_heads = {}
    for observation in hub["tag_observations"]:
        version = compute(CASES[observation["capture"]])
        revision = json.loads(version.capture)["commit_hash"]
        assert revision == observation["revision"]
        by_revision[revision] = version
        tag_heads[observation["tag"]] = revision

    first, last = hub["tag_observations"]
    assert tag_heads[first["tag"]] == last["revision"]
    assert by_revision[first["revision"]].capture == b64decode(
        CASES[first["capture"]]["expected"]["native_export_base64"]
    )
    unknown = hub["unknown_constructor"]
    definition = compute(CASES[unknown["capture"]]).manifest["definition"]
    assert definition["id"] == unknown["constructor_id"]
    assert hub_constructors_known(definition, set()) == unknown["execution_eligible"]


def test_hub_rejects_pin_on_literal_in_official_vector():
    case = CASES["hub-first-commit-unknown-constructor"]
    data = case["input"]
    raw = b64decode(data["raw_export_base64"])
    pin = {
        "pointer": "/kwargs/template",
        "requested_ref": "Summarize",
        "version_digest": CORPUS["dependency_checks"]["child"],
    }
    with pytest.raises(AssetError, match="^invalid_dependency$"):
        prompt_version(data["profile"], raw, [pin])
    assert_identity(prompt_version(data["profile"], raw, []), case["expected"])


def test_hub_pins_only_explicit_reference_occurrences():
    data = CASES["hub-first-commit-unknown-constructor"]["input"]
    record = json.loads(b64decode(data["raw_export_base64"]))
    selector = "fixtures/child:production"
    record["manifest"]["kwargs"]["ref/~"] = [{"$seif_hub_prompt_ref": selector}]
    raw = jcs_bytes(record)
    pin = {
        "pointer": "/kwargs/ref~1~0/0/$seif_hub_prompt_ref",
        "requested_ref": selector,
        "version_digest": CORPUS["dependency_checks"]["child"],
    }
    version = prompt_version(data["profile"], raw, [pin])
    assert version.manifest["definition"] == record["manifest"]
    assert version.manifest["deps"] == [pin]
    with pytest.raises(AssetError, match="^unresolved_dependency$"):
        prompt_version(data["profile"], raw, [])
    with pytest.raises(AssetError, match="^invalid_dependency$"):
        prompt_version(data["profile"], raw, [pin, pin])
    with pytest.raises(AssetError, match="^invalid_dependency$"):
        prompt_version(data["profile"], raw, [{**pin, "requested_ref": "fixtures/child"}])
    record["manifest"]["kwargs"]["ref/~"][0]["extra"] = True
    with pytest.raises(AssetError, match="^invalid_hub_reference$"):
        prompt_version(data["profile"], jcs_bytes(record), [pin])


def available_manifests():
    return {
        case["expected"]["version_digest"]: json.loads(
            b64decode(case["expected"]["canonical_manifest_base64"])
        )
        for case in CASES.values()
        if "version_digest" in case["expected"]
    }


@pytest.mark.parametrize(
    "case", CORPUS["dependency_checks"]["cases"], ids=lambda case: case["state"]
)
def test_pinned_dependencies(case):
    group = CORPUS["dependency_checks"]
    root, child = group["root"], group["child"]
    manifests = available_manifests()
    revoked = set()
    if case["state"] == "missing_child":
        del manifests[child]
    elif case["state"] == "cyclic_child":
        manifests[child]["deps"] = [{"version_digest": root}]
    elif case["state"] == "revoked_child":
        revoked.add(child)

    expected = case["expected"]
    if "error" in expected:
        with pytest.raises(AssetError, match=f"^{expected['error']}$"):
            dependency_closure(root, manifests, revoked)
    else:
        assert dependency_closure(root, manifests, revoked) == expected["dependencies"]


@pytest.mark.parametrize("pending_source", ["target", "dependency", "hub_capture"])
def test_production_requires_a_recorded_review(pending_source):
    data = CORPUS["governance"]
    manifests = available_manifests()
    capture_findings = {}
    capture = None
    if pending_source == "hub_capture":
        record = {
            "commit_hash": "a" * 64,
            "manifest": {"template": "hello"},
            "futureRouting": {"enabled": True},
        }
        pending = prompt_version("langsmith-hub-prompt/1", jcs_bytes(record), [])
        capture = pending.capture_digest
        capture_findings = {pending.version_digest: {capture: pending.requires_review}}
    else:
        pending = compute(CASES["langfuse-unknown-content-field"])
    manifests[pending.version_digest] = pending.manifest
    target = pending
    if pending_source == "dependency":
        child_pin = {**pending.manifest["deps"][0], "version_digest": pending.version_digest}
        target = prompt_version(
            pending.manifest["profile"],
            b64decode(CASES["langfuse-chat-compact"]["input"]["raw_export_base64"]),
            [child_pin],
        )
        manifests[target.version_digest] = target.manifest

    decisions = {}
    history = AssetHistory(
        data["workspace_id"],
        data["asset_id"],
        manifests,
        decisions,
        capture_findings=capture_findings,
    )
    first_import = data["attempts"][0]["input"]["event"]
    source = {**first_import["source"], "capture_digest": target.capture_digest}
    if pending_source == "hub_capture":
        source.update(
            adapter=target.manifest["profile"],
            locator={"host": "https://hub.example", "owner": "fixtures", "repo": "prompt"},
            revision=record["commit_hash"],
        )
    assert history.apply(
        {**first_import, "source": source, "version_digest": target.version_digest}
    ) == ("appended")
    promotion = next(
        attempt["input"]["event"]
        for attempt in data["attempts"]
        if attempt["input"].get("event", {}).get("event_id") == "promote-v9"
    )
    promotion = {**promotion, "expected_revision": 1, "new_version_digest": target.version_digest}
    scope = {
        "workspace_id": data["workspace_id"],
        "asset_id": data["asset_id"],
        "version_digest": target.version_digest,
        "dependencies": dependency_closure(target.version_digest, manifests, set()),
        "environment": promotion["environment"],
        "label": "production",
    }
    ratification = data["decisions"][promotion["decision_ref"]]["ratification"]
    decisions[promotion["decision_ref"], promotion["decision_revision"]] = {
        "scope": scope,
        "action": "promote",
        "ratification": ratification,
    }
    assert pending.requires_review == ("futureRouting",)
    history.record_review(pending.version_digest, "otherField", capture_digest=capture)
    with pytest.raises(AssetError, match="^pending_review$"):
        history.apply(promotion)
    assert history.production(promotion["environment"], set()) is None
    assert len(history.events) == 1
    history.record_review(pending.version_digest, "futureRouting", capture_digest=capture)
    assert history.apply(promotion) == "appended"
    assert (
        history.production(promotion["environment"], set())["version_digest"]
        == target.version_digest
    )


def test_noop_event_id_binds_even_after_the_revision_advances():
    data = CORPUS["governance"]
    events = {
        attempt["input"]["event"]["event_id"]: attempt["input"]["event"]
        for attempt in data["attempts"]
        if "event" in attempt["input"]
    }
    history = AssetHistory(data["workspace_id"], data["asset_id"], available_manifests(), {})
    assert history.apply(events["import-a"]) == "appended"
    duplicate = {**events["duplicate-import"], "event_id": "fresh-duplicate"}
    assert history.apply(duplicate) == "noop"
    assert history.apply(events["import-other-origin"]) == "appended"
    assert history.apply(duplicate) == "noop"
    with pytest.raises(AssetError, match="^event_id_conflict$"):
        history.apply({**duplicate, "actor": "another-fixture-actor"})
    stale = {**duplicate, "event_id": "fresh-stale", "expected_revision": 1}
    with pytest.raises(AssetError, match="^stale_revision$"):
        history.apply(stale)
    assert len(history.events) == 2


def test_governance_replay():
    data = CORPUS["governance"]
    environment = data["environment"]
    decisions = {}
    for ref, value in data["decisions"].items():
        raw = b64decode(value["ratified_artifact_base64"])
        assert sha256(raw) == value["revision"]
        parsed = parse_envelope(raw.decode("utf-8"))
        assert parsed.frontmatter["status"] == "RATIFIED"
        assert parsed.frontmatter["module_id"] == ref
        assert parsed.body == {"scope": value["scope"], "action": value["action"]}
        ratification = {key: parsed.frontmatter[key] for key in value["ratification"]}
        assert ratification == value["ratification"]
        decisions[ref, value["revision"]] = {**parsed.body, "ratification": ratification}
    history = AssetHistory(data["workspace_id"], data["asset_id"], available_manifests(), decisions)
    accepted = []
    pinned_build = None
    withdrawn = set()
    for attempt in data["attempts"]:
        step, expected = attempt["input"], attempt["expected"]
        if "event" in step:
            event = step["event"]
            content_verified = step.get("content_verified", True)
            if "error" in expected:
                with pytest.raises(AssetError, match=f"^{expected['error']}$"):
                    history.apply(
                        event, content_verified=content_verified, withdrawn=frozenset(withdrawn)
                    )
            else:
                result = history.apply(
                    event, content_verified=content_verified, withdrawn=frozenset(withdrawn)
                )
                assert result == expected["outcome"]
                accepted.append(event)
                if event["event_id"] == "duplicate-import":
                    with pytest.raises(AssetError, match="^event_id_conflict$"):
                        history.apply({**event, "actor": "another-fixture-actor"})
        elif "pin_build" in step:
            pinned_build = history.production(environment, withdrawn)["version_digest"]
        else:
            withdrawn.add(step["withdraw"])

        assert len(history.events) == expected["revision"]
        if "latest" in expected:
            assert history.latest == expected["latest"]
        if "production" in expected:
            assert history.production(environment, withdrawn) == expected["production"]
        if "build_pin" in expected:
            assert pinned_build == expected["build_pin"]

    replayed = AssetHistory(
        data["workspace_id"], data["asset_id"], available_manifests(), decisions
    )
    for event in accepted:
        replayed.apply(event)
    assert replayed.events == history.events
    assert replayed.event_bodies == history.event_bodies
    duplicate = next(event for event in accepted if event["event_id"] == "duplicate-import")
    assert replayed.apply(duplicate) == "noop"
    with pytest.raises(AssetError, match="^event_id_conflict$"):
        replayed.apply({**duplicate, "actor": "another-fixture-actor"})
    assert replayed.latest == history.latest
    assert replayed.captures == history.captures
    assert replayed.versions == set(data["expected_versions"])
    assert replayed.production(environment, withdrawn) == history.production(environment, withdrawn)
