"""Offline semantic, binding, narrowing, and pre-dispatch tests for F10 Build contracts."""

from __future__ import annotations

import copy
import hashlib
import json
from pathlib import Path
from typing import Any

import jsonschema
import pytest
import referencing
import referencing.jsonschema
import rfc8785

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "071-build-capability-profile"
SCHEMA_DIR = ROOT.parent / "seif-schema" / "experiments" / "build-capability-profile"
VIEW_SCHEMA_DIR = ROOT.parent / "seif-schema" / "experiments" / "view"
PROFILE_SCHEMA_PATH = SCHEMA_DIR / "SEIF-BUILD-CAPABILITY-PROFILE-v1.schema.json"
BUILD_SCHEMA_PATH = SCHEMA_DIR / "SEIF-APPLICATION-BUILD-v1.schema.json"

MAX_DOCUMENT_BYTES = 1_048_576
SUPPORTED_BEHAVIOR_SCHEMAS = {"seif.application.behavior-release.v1"}
SUPPORTED_VISUAL_SCHEMAS = {"seif.view-app.v1"}


def _parse_strict_bytes(raw_bytes: bytes) -> Any:
    if len(raw_bytes) > MAX_DOCUMENT_BYTES:
        raise ValueError("size")
    try:
        text = raw_bytes.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise ValueError("invalid_utf8") from exc

    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate_key")
            result[key] = value
        return result

    return json.loads(
        text,
        object_pairs_hook=pairs,
        parse_constant=lambda _: (_ for _ in ()).throw(ValueError("non_json_number")),
    )


def _jcs_digest(obj: dict[str, Any], *, omit_digest: bool = False) -> str:
    payload = copy.deepcopy(obj)
    if omit_digest:
        payload.pop("digest", None)
    return "sha256:" + hashlib.sha256(rfc8785.dumps(payload)).hexdigest()


def _load_schema(path: Path) -> dict[str, Any]:
    return _parse_strict_bytes(path.read_bytes())


def _schema_errors(doc: Any, schema_path: Path) -> list[jsonschema.ValidationError]:
    validator = jsonschema.Draft202012Validator(_load_schema(schema_path))
    return list(validator.iter_errors(doc))


def _tool_key(item: dict[str, Any]) -> tuple[str, str]:
    return item["server_id"], item["name"]


def _tool_tuple(item: dict[str, Any]) -> tuple[str, str, str, str]:
    return item["server_id"], item["name"], item["version"], item["descriptor_digest"]


def _skill_tuple(item: dict[str, Any]) -> tuple[str, str]:
    return item["id"], item["version_digest"]


def _source_tuple(item: dict[str, Any]) -> tuple[str, str, str, str]:
    return item["id"], item["version"], item["digest"], item["classification"]


def _profile_error(profile: Any) -> str | None:
    if _schema_errors(profile, PROFILE_SCHEMA_PATH):
        return "schema"
    if profile["digest"] != _jcs_digest(profile, omit_digest=True):
        return "digest"

    tools = [_tool_key(item) for item in profile["tools"]]
    if tools != sorted(tools) or len(tools) != len(set(tools)):
        return "tool_identity"
    skills = [item["id"] for item in profile["skills"]]
    if skills != sorted(skills) or len(skills) != len(set(skills)):
        return "skill_identity"
    sources = [item["id"] for item in profile["context_sources"]]
    if sources != sorted(sources) or len(sources) != len(set(sources)):
        return "context_source_identity"
    return None


def _build_manifest_error(
    manifest: Any,
    *,
    profile: dict[str, Any],
    composition_lock: dict[str, Any],
    view_app: dict[str, Any] | None = None,
    context_builds: dict[str, dict[str, Any]] | None = None,
) -> str | None:
    if _schema_errors(manifest, BUILD_SCHEMA_PATH):
        return "schema"
    if manifest["digest"] != _jcs_digest(manifest, omit_digest=True):
        return "digest"
    if manifest["behavior_release"]["schema"] not in SUPPORTED_BEHAVIOR_SCHEMAS:
        return "unsupported_behavior_schema"
    if manifest["visual_package"]["schema"] not in SUPPORTED_VISUAL_SCHEMAS:
        return "unsupported_visual_schema"

    ctx_ids = [item["id"] for item in manifest["context_builds"]]
    if ctx_ids != sorted(ctx_ids) or len(ctx_ids) != len(set(ctx_ids)):
        return "context_build_identity"

    lock_digest = _jcs_digest(composition_lock)
    if manifest["composition_lock"]["digest"] != lock_digest:
        return "lock_mismatch"
    if profile["composition_lock"]["digest"] != lock_digest:
        return "profile_lock_mismatch"
    if manifest["capability_profile"]["digest"] != profile["digest"]:
        return "profile_mismatch"
    if (
        manifest["application_id"] != profile["build"]["application_id"]
        or manifest["build_id"] != profile["build"]["build_id"]
        or manifest["version"] != profile["build"]["version"]
    ):
        return "build_identity_mismatch"
    if view_app is not None:
        vp = manifest["visual_package"]
        if (
            vp["schema"] != view_app["schema"]
            or vp["id"] != view_app["id"]
            or vp["version"] != view_app["version"]
            or vp["digest"] != _jcs_digest(view_app)
        ):
            return "visual_package_mismatch"
    if context_builds is not None:
        for item in manifest["context_builds"]:
            cb = context_builds.get(item["id"])
            if (
                cb is None
                or item["version"] != cb["version"]
                or item["digest"] != _jcs_digest(cb, omit_digest=True)
                or item["digest"] != cb["digest"]
            ):
                return "context_build_mismatch"
    return None


def _host_policy_narrows(profile: dict[str, Any], policy: dict[str, Any]) -> bool:
    profile_tools = {_tool_tuple(item) for item in profile["tools"]}
    profile_skills = {_skill_tuple(item) for item in profile["skills"]}
    profile_sources = {_source_tuple(item) for item in profile["context_sources"]}

    policy_tools = {_tool_tuple(item) for item in policy.get("tools", [])}
    policy_skills = {_skill_tuple(item) for item in policy.get("skills", [])}
    policy_sources = {_source_tuple(item) for item in policy.get("context_sources", [])}

    return (
        policy_tools <= profile_tools
        and policy_skills <= profile_skills
        and policy_sources <= profile_sources
    )


def _effective_tools(
    profile: dict[str, Any],
    policy: dict[str, Any],
    authorization: dict[str, Any],
) -> set[tuple[str, str, str, str]]:
    if not _host_policy_narrows(profile, policy):
        raise PermissionError("host_policy_widens")
    profile_tools = {_tool_tuple(item) for item in profile["tools"]}
    policy_tools = {_tool_tuple(item) for item in policy.get("tools", [])}
    auth_tools = {_tool_tuple(item) for item in authorization.get("tools", [])}
    return profile_tools & policy_tools & auth_tools


def _effective_sources(
    profile: dict[str, Any],
    policy: dict[str, Any],
    authorization: dict[str, Any],
) -> set[tuple[str, str, str, str]]:
    if not _host_policy_narrows(profile, policy):
        raise PermissionError("host_policy_widens")
    profile_sources = {_source_tuple(item) for item in profile["context_sources"]}
    policy_sources = {_source_tuple(item) for item in policy.get("context_sources", [])}
    auth_sources = {_source_tuple(item) for item in authorization.get("context_sources", [])}
    return profile_sources & policy_sources & auth_sources


def _dispatch_tool(
    *,
    profile: dict[str, Any],
    policy: dict[str, Any],
    authorization: dict[str, Any],
    invocation: dict[str, Any],
    resolved_descriptor: dict[str, Any],
    sink: list[dict[str, Any]],
) -> None:
    effective = _effective_tools(profile, policy, authorization)
    candidate = _tool_tuple(invocation)
    if candidate not in effective:
        raise PermissionError("tool_not_effective")
    if (
        resolved_descriptor.get("server_id") != invocation["server_id"]
        or resolved_descriptor.get("name") != invocation["name"]
        or resolved_descriptor.get("version") != invocation["version"]
    ):
        raise PermissionError("descriptor_identity_mismatch")
    expected_descriptor = {
        "server_id": resolved_descriptor["server_id"],
        "name": resolved_descriptor["name"],
        "version": resolved_descriptor["version"],
        "input_schema": resolved_descriptor["input_schema"],
    }
    if _jcs_digest(expected_descriptor) != invocation["descriptor_digest"]:
        raise PermissionError("descriptor_digest_mismatch")
    sink.append(copy.deepcopy(invocation))


def _verify_references(
    profile: dict[str, Any],
    resolution: dict[str, Any],
    *,
    policy: dict[str, Any] | None = None,
    authorization: dict[str, Any] | None = None,
) -> None:
    skill_records = {
        (item["id"], item["version_digest"]): item for item in resolution.get("skills", [])
    }
    for skill in profile["skills"]:
        record = skill_records.get((skill["id"], skill["version_digest"]))
        if not record:
            raise LookupError("missing_skill")
        if (
            record.get("status") != "active"
            or record.get("production_head") is not True
            or record.get("dependencies_revoked") is not False
            or record.get("decision_verified") is not True
        ):
            raise PermissionError("invalid_skill_state")

    effective_sources = (
        _effective_sources(profile, policy, authorization)
        if policy is not None and authorization is not None
        else {_source_tuple(s) for s in profile["context_sources"]}
    )
    source_records = {
        (item["id"], item["version"], item["digest"]): item
        for item in resolution.get("context_sources", [])
    }
    for source in profile["context_sources"]:
        if _source_tuple(source) not in effective_sources:
            raise PermissionError("context_source_not_effective")
        record = source_records.get((source["id"], source["version"], source["digest"]))
        if not record or record.get("status") != "available":
            raise LookupError("unavailable_context_source")


def _vector(name: str) -> Any:
    return _parse_strict_bytes((CORPUS / name).read_bytes())


def _validate_view_app_schema(view_app: dict[str, Any]) -> None:
    common_schema = _load_schema(VIEW_SCHEMA_DIR / "common.schema.json")
    app_schema = _load_schema(VIEW_SCHEMA_DIR / "view-app-v1.schema.json")
    registry = referencing.Registry().with_resources(
        [
            ("common.schema.json", referencing.jsonschema.DRAFT202012.create_resource(common_schema)),
            (common_schema["$id"], referencing.jsonschema.DRAFT202012.create_resource(common_schema)),
            (app_schema["$id"], referencing.jsonschema.DRAFT202012.create_resource(app_schema)),
        ]
    )
    validator = jsonschema.Draft202012Validator(app_schema, registry=registry)
    errors = list(validator.iter_errors(view_app))
    assert not errors, errors


def test_valid_profile_and_application_build_bind_lock_view_context_and_descriptor() -> None:
    profile = _vector("valid/minimal-profile.json")
    manifest = _vector("valid/application-build.json")
    lock = _vector("fixtures/composition-lock.json")
    descriptor = _vector("fixtures/tool-descriptor.json")
    view_app = _vector("fixtures/view-app.json")
    context_build = _vector("fixtures/context-build.json")

    _validate_view_app_schema(view_app)
    assert _profile_error(profile) is None
    assert profile["tools"][0]["descriptor_digest"] == _jcs_digest(descriptor)
    assert isinstance(manifest["visual_package"]["version"], int)
    assert (
        _build_manifest_error(
            manifest,
            profile=profile,
            composition_lock=lock,
            view_app=view_app,
            context_builds={context_build["id"]: context_build},
        )
        is None
    )


def test_visual_package_change_leaves_behavior_release_digest_unchanged() -> None:
    profile = _vector("valid/minimal-profile.json")
    manifest = _vector("valid/application-build.json")
    lock = _vector("fixtures/composition-lock.json")

    updated = copy.deepcopy(manifest)
    updated["visual_package"]["version"] = 2
    updated["visual_package"]["digest"] = "sha256:" + "7" * 64
    updated["digest"] = _jcs_digest(updated, omit_digest=True)

    assert updated["digest"] != manifest["digest"]
    assert updated["behavior_release"]["digest"] == manifest["behavior_release"]["digest"]
    assert _build_manifest_error(updated, profile=profile, composition_lock=lock) is None


def test_unsupported_artifact_schema_and_string_visual_version_are_rejected() -> None:
    profile = _vector("valid/minimal-profile.json")
    manifest = _vector("valid/application-build.json")
    lock = _vector("fixtures/composition-lock.json")

    bad_behavior = copy.deepcopy(manifest)
    bad_behavior["behavior_release"]["schema"] = "seif.application.behavior-release.v2"
    bad_behavior["digest"] = _jcs_digest(bad_behavior, omit_digest=True)
    assert (
        _build_manifest_error(bad_behavior, profile=profile, composition_lock=lock)
        == "unsupported_behavior_schema"
    )

    bad_visual_ver = copy.deepcopy(manifest)
    bad_visual_ver["visual_package"]["version"] = "1.0.0"
    bad_visual_ver["digest"] = _jcs_digest(bad_visual_ver, omit_digest=True)
    assert (
        _build_manifest_error(bad_visual_ver, profile=profile, composition_lock=lock)
        == "schema"
    )


def test_manifest_profile_mismatch_is_rejected() -> None:
    vector = _vector("invalid/manifest-profile-mismatch.json")
    lock = _vector("fixtures/composition-lock.json")
    assert _profile_error(vector["profile"]) is None
    assert (
        _build_manifest_error(
            vector["manifest"], profile=vector["profile"], composition_lock=lock
        )
        == "profile_mismatch"
    )


def test_raw_utf8_byte_limit_enforced_before_json_parse() -> None:
    spec = _vector("invalid/oversized-profile.json")
    base_bytes = (CORPUS / spec["fixture"]).read_bytes()
    oversized = b" " * spec["leading_whitespace_bytes"] + base_bytes
    assert len(oversized) > MAX_DOCUMENT_BYTES
    with pytest.raises(ValueError, match="size"):
        _parse_strict_bytes(oversized)


def test_inline_credentials_and_url_server_id_are_rejected_by_schema() -> None:
    profile = _vector("invalid/credential-in-profile.json")
    assert _profile_error(profile) == "schema"

    url_profile = _vector("valid/minimal-profile.json")
    url_profile["tools"][0]["server_id"] = "https://host/mcp"
    url_profile["digest"] = _jcs_digest(url_profile, omit_digest=True)
    assert _profile_error(url_profile) == "schema"


def test_tool_identity_cannot_be_redeclared_at_another_version() -> None:
    profile = _vector("invalid/duplicate-tool-identity.json")
    assert _profile_error(profile) == "tool_identity"


def test_host_policy_narrowing_is_enforced_independently_for_tools_skills_and_sources() -> None:
    vector = _vector("invalid/host-policy-widens.json")
    profile = vector["profile"]
    assert _profile_error(profile) is None
    assert not _host_policy_narrows(profile, vector["host_policy"])

    base = _vector("valid/minimal-profile.json")
    assert _host_policy_narrows(base, {"tools": [], "skills": [], "context_sources": []})
    assert _host_policy_narrows(
        base,
        {
            "tools": base["tools"],
            "skills": base["skills"],
            "context_sources": base["context_sources"],
        },
    )

    for axis in ("tools", "skills", "context_sources"):
        widened = {"tools": [], "skills": [], "context_sources": []}
        widened[axis] = copy.deepcopy(base[axis])
        if axis == "tools":
            widened[axis][0]["descriptor_digest"] = "sha256:" + "f" * 64
        elif axis == "skills":
            widened[axis][0]["version_digest"] = "sha256:" + "f" * 64
        else:
            widened[axis][0]["digest"] = "sha256:" + "f" * 64
        assert not _host_policy_narrows(base, widened)


def test_undeclared_tool_invocation_is_denied_before_dispatch_with_zero_effects() -> None:
    vector = _vector("invalid/undeclared-tool-invocation.json")
    profile = vector["profile"]
    descriptor = _vector("fixtures/tool-descriptor.json")
    assert _profile_error(profile) is None

    calls: list[dict[str, Any]] = []
    with pytest.raises(PermissionError, match="tool_not_effective"):
        _dispatch_tool(
            profile=profile,
            policy={"tools": profile["tools"], "skills": [], "context_sources": []},
            authorization={"tools": [vector["invocation"]]},
            invocation=vector["invocation"],
            resolved_descriptor=descriptor,
            sink=calls,
        )
    assert calls == []


def test_policy_removed_tool_invocation_is_denied_before_dispatch_with_zero_effects() -> None:
    vector = _vector("invalid/policy-removed-tool-invocation.json")
    descriptor = _vector("fixtures/tool-descriptor.json")
    assert _profile_error(vector["profile"]) is None

    calls: list[dict[str, Any]] = []
    with pytest.raises(PermissionError, match="tool_not_effective"):
        _dispatch_tool(
            profile=vector["profile"],
            policy=vector["host_policy"],
            authorization=vector["authorization"],
            invocation=vector["invocation"],
            resolved_descriptor=descriptor,
            sink=calls,
        )
    assert calls == []


def test_stale_or_mismatched_tool_descriptor_fails_closed_before_dispatch() -> None:
    vector = _vector("invalid/stale-tool-descriptor.json")
    profile = vector["profile"]
    assert _profile_error(profile) is None
    tool = profile["tools"][0]

    calls: list[dict[str, Any]] = []
    with pytest.raises(PermissionError, match="descriptor_digest_mismatch"):
        _dispatch_tool(
            profile=profile,
            policy={"tools": [tool], "skills": [], "context_sources": []},
            authorization={"tools": [tool]},
            invocation=tool,
            resolved_descriptor=vector["resolved_descriptor"],
            sink=calls,
        )
    assert calls == []

    wrong_identity_descriptor = copy.deepcopy(_vector("fixtures/tool-descriptor.json"))
    wrong_identity_descriptor["server_id"] = "seif.other"
    with pytest.raises(PermissionError, match="descriptor_identity_mismatch"):
        _dispatch_tool(
            profile=profile,
            policy={"tools": [tool], "skills": [], "context_sources": []},
            authorization={"tools": [tool]},
            invocation=tool,
            resolved_descriptor=wrong_identity_descriptor,
            sink=calls,
        )
    assert calls == []

    valid_descriptor = _vector("fixtures/tool-descriptor.json")
    _dispatch_tool(
        profile=profile,
        policy={"tools": [tool], "skills": [], "context_sources": []},
        authorization={"tools": [tool]},
        invocation=tool,
        resolved_descriptor=valid_descriptor,
        sink=calls,
    )
    assert len(calls) == 1


def test_governed_skill_and_context_source_resolution_fail_closed_across_all_invalid_states() -> None:
    revoked = _vector("invalid/revoked-skill.json")
    assert _profile_error(revoked["profile"]) is None
    with pytest.raises(PermissionError, match="invalid_skill_state"):
        _verify_references(revoked["profile"], revoked["resolution"])

    unavailable = _vector("invalid/unavailable-context-source.json")
    assert _profile_error(unavailable["profile"]) is None
    with pytest.raises(LookupError, match="unavailable_context_source"):
        _verify_references(unavailable["profile"], unavailable["resolution"])

    valid_profile = _vector("valid/minimal-profile.json")
    skill = valid_profile["skills"][0]
    source = valid_profile["context_sources"][0]
    base_policy = {
        "tools": valid_profile["tools"],
        "skills": valid_profile["skills"],
        "context_sources": valid_profile["context_sources"],
    }
    base_auth = {"tools": valid_profile["tools"], "context_sources": valid_profile["context_sources"]}
    healthy_skill = {
        "id": skill["id"],
        "version_digest": skill["version_digest"],
        "status": "active",
        "production_head": True,
        "dependencies_revoked": False,
        "decision_verified": True,
    }
    healthy_source = {
        "id": source["id"],
        "version": source["version"],
        "digest": source["digest"],
        "status": "available",
    }

    _verify_references(
        valid_profile,
        {"skills": [healthy_skill], "context_sources": [healthy_source]},
        policy=base_policy,
        authorization=base_auth,
    )

    # Missing skill fails closed.
    with pytest.raises(LookupError, match="missing_skill"):
        _verify_references(valid_profile, {"skills": [], "context_sources": [healthy_source]})

    # Omitted governance fields must fail closed (never fail open on None).
    for omitted_key in ("dependencies_revoked", "decision_verified"):
        omitted = copy.deepcopy(healthy_skill)
        omitted.pop(omitted_key)
        with pytest.raises(PermissionError, match="invalid_skill_state"):
            _verify_references(valid_profile, {"skills": [omitted], "context_sources": [healthy_source]})

    # Stale production head, revoked transitive dependencies, or unratified decision fail closed.
    for mutation in (
        {"production_head": False},
        {"dependencies_revoked": True},
        {"decision_verified": False},
    ):
        bad_skill = {**healthy_skill, **mutation}
        with pytest.raises(PermissionError, match="invalid_skill_state"):
            _verify_references(valid_profile, {"skills": [bad_skill], "context_sources": [healthy_source]})

    # Skill version_digest mismatch fails closed.
    wrong_digest_skill = {**healthy_skill, "version_digest": "sha256:" + "0" * 64}
    with pytest.raises(LookupError, match="missing_skill"):
        _verify_references(valid_profile, {"skills": [wrong_digest_skill], "context_sources": [healthy_source]})

    # Missing or digest-mismatched context source fails closed.
    with pytest.raises(LookupError, match="unavailable_context_source"):
        _verify_references(valid_profile, {"skills": [healthy_skill], "context_sources": []})
    wrong_digest_source = {**healthy_source, "digest": "sha256:" + "0" * 64}
    with pytest.raises(LookupError, match="unavailable_context_source"):
        _verify_references(valid_profile, {"skills": [healthy_skill], "context_sources": [wrong_digest_source]})

    # Context source excluded by host policy or missing independent grant fails closed.
    with pytest.raises(PermissionError, match="context_source_not_effective"):
        _verify_references(
            valid_profile,
            {"skills": [healthy_skill], "context_sources": [healthy_source]},
            policy={**base_policy, "context_sources": []},
            authorization=base_auth,
        )
    with pytest.raises(PermissionError, match="context_source_not_effective"):
        _verify_references(
            valid_profile,
            {"skills": [healthy_skill], "context_sources": [healthy_source]},
            policy=base_policy,
            authorization={**base_auth, "context_sources": []},
        )


def test_strict_reader_rejects_duplicate_json_keys_and_non_finite_numbers() -> None:
    with pytest.raises(ValueError, match="duplicate_key"):
        _parse_strict_bytes(b'{"schema":"seif.build-capability-profile.v1","schema":"other"}')
    with pytest.raises(ValueError, match="non_json_number"):
        _parse_strict_bytes(b'{"x":NaN}')
