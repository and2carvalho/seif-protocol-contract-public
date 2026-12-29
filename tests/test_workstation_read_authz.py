"""Independent offline checks for candidate corpus 063; no server or network."""
from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus/063-workstation-read-authz"
SCHEMA_ROOT = ROOT.parent / "seif-schema/experiments/workstation-read-authz"
INDEX = json.loads((CORPUS / "index.json").read_text(encoding="utf-8"))
RANK = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2}
BODY_ACTIONS = {"read.context-entry.body", "read.room.messages", "read.journal.entries"}
ACTION_RESOURCES = {
    "read.perspective.own": {"session", "workstation-session"},
    "read.lineage.metadata": {"session"},
    "read.context-entry.metadata": {"host", "workspace", "session"},
    "read.context-entry.body": {"host", "workspace", "session"},
    "read.room.metadata": {"room"},
    "read.room.messages": {"room"},
    "read.journal.metadata": {"journal"},
    "read.journal.entries": {"journal"},
}


def strict_json(path: Path):
    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                raise ValueError(f"duplicate JSON key: {key}")
            out[key] = value
        return out

    return json.loads(path.read_text(encoding="utf-8"), object_pairs_hook=pairs)


def instant(value: str) -> datetime:
    return datetime.fromisoformat(value.replace("Z", "+00:00"))


class ContractSchemas:
    def __init__(self):
        import jsonschema
        from referencing import Registry, Resource

        if not SCHEMA_ROOT.is_dir():
            pytest.skip("candidate schema checkout unavailable")
        docs = [strict_json(p) for p in sorted(SCHEMA_ROOT.glob("*.schema.json"))]
        registry = Registry().with_resources((doc["$id"], Resource.from_contents(doc)) for doc in docs)
        self.validators = {
            "seif.read-grant.v1": jsonschema.Draft202012Validator(
                strict_json(SCHEMA_ROOT / "read-grant-v1.schema.json"), registry=registry
            ),
            "seif.read-decision.v1": jsonschema.Draft202012Validator(
                strict_json(SCHEMA_ROOT / "read-decision-v1.schema.json"), registry=registry
            ),
        }

    def valid(self, schema: str, value) -> bool:
        return self.validators[schema].is_valid(value)


def evaluate(case):
    requester = case["requester"]  # supplied by the trusted authenticator in the harness
    target = case["registry_target"]  # trusted registry result; never copied from caller input
    resource, action = case["resource"], case["action"]
    grant, state = case["grant"], case["grant_state"]
    now = instant(case["evaluated_at"])

    if requester is None:
        return "denied", "UNAUTHENTICATED", None
    if resource["kind"] not in ACTION_RESOURCES.get(action, set()):
        return "denied", "ACTION_RESOURCE_KIND_MISMATCH", None
    if (resource["kind"] == "session") != (target is not None):
        return "denied", "TARGET_UNRESOLVED", None
    if (
        requester["kind"] == "seif-session"
        and resource["kind"] == "session"
        and requester == target
        and action in {"read.perspective.own", "read.lineage.metadata", "read.context-entry.metadata", "read.context-entry.body"}
    ):
        if case.get("source_policy", "allow") == "deny":
            return "denied", "SOURCE_POLICY_DENIED", None
        return "allowed", "OWN_SESSION", None
    if (
        requester["kind"] == "workstation-session"
        and action == "read.perspective.own"
        and resource["kind"] == "workstation-session"
        and requester["id"] == resource["id"]
    ):
        return "allowed", "OWN_WORKSTATION_PERSPECTIVE", None
    if action == "read.perspective.own":
        return "denied", "OWN_PERSPECTIVE_ONLY", None
    if not case["authority_available"]:
        return "denied", "AUTHORITY_UNAVAILABLE", None
    if grant is None or state == "absent":
        return "denied", "NO_GRANT", None
    if state == "revoked":
        return "denied", "REVOKED", None
    if state != "active":
        return "denied", "INVALID_GRANT_STATE", None
    if grant["requester"] != requester:
        return "denied", "WRONG_REQUESTER", None
    if grant["target_principal"] != target:
        return "denied", "WRONG_TARGET", None
    if grant["resource"] != resource:
        return "denied", "RESOURCE_MISMATCH", None
    if grant["action"] != action:
        return "denied", "ACTION_MISMATCH", None
    if grant["grantor"] != case["resource_owner"]:
        return "denied", "GRANTOR_NOT_RESOURCE_OWNER", None
    if grant["source"]["ref"] != grant["grantor"]:
        return "denied", "INVALID_GRANT_SOURCE", None
    if now < instant(grant["issued_at"]) or now >= instant(grant["expires_at"]):
        return "denied", "EXPIRED", None
    if RANK[case["classification"]] > RANK[grant["classification_ceiling"]]:
        return "denied", "CLASSIFICATION_EXCEEDED", None
    if case.get("source_policy", "allow") == "deny":
        return "denied", "SOURCE_POLICY_DENIED", None
    if action in BODY_ACTIONS:
        record_at = case.get("record_at")
        if action in {"read.room.messages", "read.journal.entries"} and (
            record_at is None or (now - instant(record_at)).total_seconds() > grant["max_age_seconds"]
        ):
            return "denied", "RETENTION_EXCEEDED", None
    return "allowed", "VALID_EXACT_GRANT", grant["grant_id"]


def decision(case, result):
    outcome, reason, grant_id = result
    return {
        "schema": "seif.read-decision.v1",
        "decision_id": "decision-vector-1",
        "requester": case["requester"],
        "target_principal": case["registry_target"],
        "resource": case["resource"],
        "action": case["action"],
        "outcome": outcome,
        "denial_code": None if outcome == "allowed" else "NOT_AUTHORIZED",
        "grant_id": grant_id if outcome == "allowed" else None,
        "evaluated_at": case["evaluated_at"],
        "redactions": [],
    }


@pytest.mark.parametrize("entry", INDEX["cases"], ids=lambda item: item["id"])
def test_workstation_read_authorization_vector(entry):
    case = strict_json(CORPUS / entry["path"])
    schemas = ContractSchemas()
    if case["grant"] is not None:
        schema_valid = schemas.valid("seif.read-grant.v1", case["grant"])
        assert schema_valid == case.get("grant_schema_valid_expected", True), entry["id"]
    else:
        schema_valid = True
    result = ("denied", "INVALID_GRANT_SCHEMA", None) if not schema_valid else evaluate(case)
    assert result[0] == entry["expected"] == case["expected"]["outcome"]
    assert result[1] == case["expected"]["internal_reason"]
    public_decision = decision(case, result)
    assert schemas.valid("seif.read-decision.v1", public_decision), entry["id"]
    if case["resource"]["kind"] not in ACTION_RESOURCES.get(case["action"], set()):
        forged_allow = decision(case, ("allowed", "FORGED", "grant-forged"))
        assert not schemas.valid("seif.read-decision.v1", forged_allow), entry["id"]
    if result[0] == "denied":
        assert public_decision["denial_code"] == "NOT_AUTHORIZED"
        assert public_decision["grant_id"] is None
