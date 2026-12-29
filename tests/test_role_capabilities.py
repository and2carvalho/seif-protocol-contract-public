"""Offline semantic checks for the candidate role-capabilities corpus."""

from __future__ import annotations

import json
import re
import time
from pathlib import Path, PurePosixPath, PureWindowsPath

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "066-role-capabilities"
KNOWN_SEIF = {"admin audit"}
KNOWN_TOOLS = {"shell.read", "shell.write", "fs.write", "net.egress", "process.spawn"}
KNOWN_EXT = {"github.issue.create", "github.pr.merge"}
ACTION_RE = re.compile(
    r"^(?:seif:([a-z0-9][a-z0-9-]*(?: [a-z0-9][a-z0-9-]*)*)|"
    r"tool:(shell\.read|shell\.write|fs\.write|net\.egress|process\.spawn)|"
    r"ext:([a-z0-9-]+(?:\.[a-z0-9-]+)+))$"
)


def recognized(action: object) -> bool:
    if not isinstance(action, str):
        return False
    match = ACTION_RE.fullmatch(action)
    if not match:
        return False
    seif, tool, external = match.groups()
    return (seif in KNOWN_SEIF) if seif else ((tool in KNOWN_TOOLS) if tool else external in KNOWN_EXT)


def safe_scope(scope: object) -> bool:
    if not isinstance(scope, dict) or set(scope) - {"repos", "paths", "worktree"}:
        return False
    for field in ("repos", "paths"):
        values = scope.get(field, [])
        if not isinstance(values, list) or any(not isinstance(value, str) or not value for value in values):
            return False
        if len(values) != len(set(values)):
            return False
        if field == "paths":
            for value in values:
                if PurePosixPath(value).is_absolute() or PureWindowsPath(value).is_absolute():
                    return False
                if "\\" in value or any(part == ".." for part in value.split("/")):
                    return False
    if "worktree" in scope and (not isinstance(scope["worktree"], str) or not scope["worktree"]):
        return False
    return True


def valid_profile(document: object) -> bool:
    if not isinstance(document, dict) or document.get("schema") != "SEIF-ROLE-CAPABILITIES-v1":
        return False
    roles = document.get("roles")
    if not isinstance(roles, list):
        return False
    ids: set[str] = set()
    for role in roles:
        if not isinstance(role, dict) or set(role) - {"id", "capabilities", "deny_all"}:
            return False
        if not isinstance(role.get("id"), str) or not role["id"]:
            return False
        if role["id"] in ids:
            return False
        caps = role.get("capabilities", [])
        if not isinstance(caps, list):
            return False
        deny_all = role.get("deny_all", False)
        if not isinstance(deny_all, bool) or (deny_all and len(caps) > 0):
            return False
        ids.add(role["id"])
        pairs: set[tuple[str, str]] = set()
        for item in caps:
            if not isinstance(item, dict) or set(item) != {"action", "scope"}:
                return False
            if not recognized(item["action"]) or not safe_scope(item["scope"]):
                return False
            pair = (item["action"], json.dumps(item["scope"], sort_keys=True))
            if pair in pairs:
                return False
            pairs.add(pair)
    return True


def valid_request(document: object) -> bool:
    required = {"schema", "id", "agent", "role", "session", "action", "scope", "reason", "status", "requested_at"}
    optional = {"decided_at", "approval_evidence"}
    if not isinstance(document, dict) or not required <= set(document) or set(document) - required - optional:
        return False
    if document.get("schema") != "SEIF-CAPABILITY-REQUEST-v1":
        return False
    for key in ("id", "agent", "role", "session", "reason"):
        if not isinstance(document.get(key), str) or not document[key]:
            return False
    if not recognized(document["action"]) or not safe_scope(document["scope"]):
        return False
    if document["status"] not in {"requested", "approved", "rejected", "withdrawn"}:
        return False
    timestamp_re = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]+)?Z$")
    if not isinstance(document["requested_at"], str) or not timestamp_re.fullmatch(document["requested_at"]):
        return False
    if document["status"] in {"approved", "rejected", "withdrawn"}:
        if not isinstance(document.get("decided_at"), str) or not timestamp_re.fullmatch(document["decided_at"]):
            return False
    if document["status"] == "approved":
        evidence = document.get("approval_evidence")
        if not isinstance(evidence, dict) or set(evidence) != {"kind", "ref", "approver"}:
            return False
        if evidence["kind"] not in {"ratified-decision", "authenticated-approval"}:
            return False
        if not all(isinstance(evidence[key], str) and evidence[key] for key in ("ref", "approver")):
            return False
        if evidence["approver"] == document["agent"]:
            return False
    return True


def scope_intersection(left: dict, right: dict) -> dict | None:
    result: dict = {}
    for field in ("repos", "paths"):
        if field in left and field in right:
            common = sorted(set(left[field]) & set(right[field]))
            if not common:
                return None
            result[field] = common
        elif field in left:
            result[field] = sorted(left[field])
        elif field in right:
            result[field] = sorted(right[field])
    if "worktree" in left and "worktree" in right:
        if left["worktree"] != right["worktree"]:
            return None
        result["worktree"] = left["worktree"]
    elif "worktree" in left:
        result["worktree"] = left["worktree"]
    elif "worktree" in right:
        result["worktree"] = right["worktree"]
    return result


def intersect(parent: list[dict], child_role: list[dict]) -> list[dict]:
    by_action = {item["action"]: item["scope"] for item in parent}
    result = []
    for item in child_role:
        if item["action"] not in by_action:
            continue
        scope = scope_intersection(by_action[item["action"]], item["scope"])
        if scope is not None:
            result.append({"action": item["action"], "scope": scope})
    return sorted(result, key=lambda item: item["action"])


def canonical_caps(items: list[dict]) -> list[dict]:
    return sorted(items, key=lambda item: item["action"])


def case_is_valid(case: dict) -> bool:
    kind = case["kind"]
    if kind == "profile":
        return valid_profile(case["document"])
    if kind == "request":
        return valid_request(case["document"])
    if kind == "inheritance":
        expected = intersect(case["parent_effective"], case["child_role"])
        return canonical_caps(case["child_effective"]) == expected
    raise AssertionError(f"unknown vector kind: {kind}")


def test_role_capability_vectors_match_expected_outcomes() -> None:
    index = json.loads((CORPUS / "index.json").read_text(encoding="utf-8"))
    assert index["id"] == "066-role-capabilities"
    for relative in index["vectors"]:
        case = json.loads((CORPUS / relative).read_text(encoding="utf-8"))
        actual = case_is_valid(case)
        assert actual is (case["expected"] == "valid"), case["id"]
        if not actual:
            assert case.get("rule") in {"R2", "R4", "C3", "Q3", "Q4"}


def test_large_role_capability_vector_validates_in_under_one_second() -> None:
    path = CORPUS / "performance" / "large-profile-200kb.json"
    assert 190_000 <= path.stat().st_size <= 230_000
    started = time.perf_counter()
    case = json.loads(path.read_text(encoding="utf-8"))
    assert case_is_valid(case)
    assert time.perf_counter() - started < 1.0
