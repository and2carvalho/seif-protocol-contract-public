"""Offline semantic and compatibility checks for the role-ingress corpus."""

from __future__ import annotations

import hashlib
import json
import os
import re
from pathlib import Path, PurePosixPath, PureWindowsPath
from typing import Any

import jsonschema

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "068-role-ingress"
SCHEMA_ROOT = Path(os.environ.get("SEIF_SCHEMA_DIR", str(ROOT.parent / "seif-schema")))
SCHEMA_PATH = SCHEMA_ROOT / "experiments" / "role-ingress" / "role-ingress-v1.schema.json"
MANIFEST_PATH = ROOT / "corpus" / "protocol-conformance-manifest-v0.1.json"
MAX_DOCUMENT_BYTES = 1_048_576

ACTIVE_PRODUCTION_SKILLS = {
    "seif-asset-promotion",
    "seif-context-cascade",
    "seif-executor",
    "seif-guru-coordination",
    "seif-hotfix",
    "seif-infra-guardian",
    "seif-issue-reporting",
    "seif-orchestrator",
    "seif-orchestrator-pair",
    "seif-round-status",
}
CONTEXT_PROFILES = {"executor", "hotfix", "guardian", "orchestrator"}
GOVERNED_ONBOARDING = {
    "plans/ecossistema/briefs/c17-onboard-executor.md",
    "plans/ecossistema/briefs/c17-onboard-hotfix.md",
    "plans/ecossistema/briefs/c17-onboard-infra-guardian.md",
    "plans/ecossistema/briefs/c17-onboard-orchestrator.md",
}
ALLOWED_PLACEHOLDERS = {"orchestrators", "guru", "executor_id", "cycle_prefix"}
PLACEHOLDER_RE = re.compile(r"\{([^{}]*)\}")


def _strict_loads(raw: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate_key")
            result[key] = value
        return result

    def constant(_: str) -> Any:
        raise ValueError("non_json_number")

    return json.loads(raw, object_pairs_hook=pairs, parse_constant=constant)


def _read(relative: str) -> Any:
    path = CORPUS / relative
    if path.stat().st_size > MAX_DOCUMENT_BYTES:
        raise ValueError("document_size")
    return _strict_loads(path.read_text(encoding="utf-8"))


def _schema_validator() -> jsonschema.Draft202012Validator:
    return jsonschema.Draft202012Validator(
        json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    )


def _valid_template(value: object) -> bool:
    if not isinstance(value, str) or not value:
        return False
    rendered_positions: list[str] = []
    index = 0
    while index < len(value):
        if value[index] == "{":
            close = value.find("}", index + 1)
            if close < 0:
                return False
            name = value[index + 1:close]
            if name not in ALLOWED_PLACEHOLDERS:
                return False
            rendered_positions.append(name)
            index = close + 1
        elif value[index] == "}":
            return False
        else:
            index += 1
    return True


def _safe_onboarding(path: object) -> bool:
    if not isinstance(path, str) or not path:
        return False
    if "\\" in path or path.startswith("/") or ":" in path or "\x00" in path:
        return False
    posix = PurePosixPath(path)
    windows = PureWindowsPath(path)
    if posix.is_absolute() or windows.is_absolute():
        return False
    components = path.split("/")
    if any(part in {"", ".", ".."} for part in components):
        return False
    return path in GOVERNED_ONBOARDING


def _valid(document: object, validator: jsonschema.Draft202012Validator) -> bool:
    if not isinstance(document, dict):
        return False
    if list(validator.iter_errors(document)):
        return False
    roles = document["roles"]
    ids = [role["id"] for role in roles]
    if len(ids) != len(set(ids)):
        return False
    if ids != sorted(ids, key=lambda value: value.encode("utf-8")):
        return False
    for role in roles:
        if role["context_profile"] not in CONTEXT_PROFILES:
            return False
        if not role["skills"] or len(role["skills"]) != len(set(role["skills"])):
            return False
        if any(skill not in ACTIVE_PRODUCTION_SKILLS for skill in role["skills"]):
            return False
        if not _safe_onboarding(role["onboarding"]):
            return False
        if not _valid_template(role["presentation"]) or not _valid_template(role["wait_for"]):
            return False
        if any(not _valid_template(item) for item in role["measure"]):
            return False
        if "{executor_id}" not in role["presentation"]:
            return False
    return True


def test_valid_role_ingress_vectors() -> None:
    validator = _schema_validator()
    index = _read("index.json")
    assert index["id"] == "068-role-ingress"
    assert index["contract"] == "seif.role-ingress.v1"
    for relative in index["valid"]:
        document = _read(relative)
        assert _valid(document, validator), relative


def test_invalid_role_ingress_vectors() -> None:
    validator = _schema_validator()
    index = _read("index.json")
    expected = {
        "invalid/capabilities-not-allowed.json": "R9",
        "invalid/unknown-field.json": "R2",
        "invalid/invalid-onboarding-path.json": "R6",
        "invalid/empty-skills.json": "R4",
        "invalid/duplicate-role-id.json": "R3",
    }
    assert set(index["invalid"]) == set(expected)
    for relative in index["invalid"]:
        document = _read(relative)
        assert not _valid(document, validator), relative


def test_strict_json_and_semantic_mutations() -> None:
    for raw in ('{"x":1,"x":2}', '{"x":NaN}'):
        try:
            _strict_loads(raw)
        except (ValueError, json.JSONDecodeError):
            pass
        else:
            raise AssertionError(f"strict JSON accepted {raw}")

    validator = _schema_validator()
    valid = _read("valid/valid-role-ingress.json")
    assert _valid(valid, validator)

    out_of_order = json.loads(json.dumps(valid))
    out_of_order["roles"] = [
        dict(valid["roles"][0], id="z-role"),
        dict(valid["roles"][0], id="a-role"),
    ]
    assert not _valid(out_of_order, validator)

    bad_placeholder = json.loads(json.dumps(valid))
    bad_placeholder["roles"][0]["presentation"] = "@guru {unknown} {executor_id}"
    assert not _valid(bad_placeholder, validator)

    duplicate = json.loads(json.dumps(valid))
    duplicate["roles"].append(json.loads(json.dumps(duplicate["roles"][0])))
    assert not _valid(duplicate, validator)


def test_presentation_uses_exact_allocated_executor() -> None:
    document = _read("valid/valid-role-ingress.json")
    role = document["roles"][0]
    presentation = role["presentation"]
    allocated = f"{role['executor_id_prefix']}-0001"
    rendered = presentation.replace("{orchestrators}", "dyan dyan-2")
    rendered = rendered.replace("{guru}", "guru-c17")
    rendered = rendered.replace("{executor_id}", allocated)
    assert rendered.count(allocated) == 1
    assert allocated in rendered
    assert role["executor_id_prefix"] not in rendered.replace(allocated, "")


def test_corpus_manifest_and_index_hash() -> None:
    manifest = _strict_loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    matches = [entry for entry in manifest["entries"] if entry["id"] == "068-role-ingress"]
    assert len(matches) == 1
    entry = matches[0]
    assert entry["path"] == "corpus/068-role-ingress/index.json"
    assert entry["layer"] == "seif.role-ingress.v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()
