from __future__ import annotations

import base64
import hashlib
import json
from datetime import datetime
from itertools import pairwise
from pathlib import Path

import jsonschema
import rfc8785
from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
from cryptography.hazmat.primitives.serialization import Encoding, PublicFormat

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "docs/schemas/SEIF-TEAM-CHARTER-v1.json"
CORPUS = ROOT / "corpus/080-team-charter-v1"
TEST_OWNER_KEY_ID = "test-owner-anchor"
TEST_ANCHOR_SCOPE = json.loads((CORPUS / "index.json").read_text(encoding="utf-8"))["test_only_trust_anchors"][TEST_OWNER_KEY_ID]
TEST_ANCHOR = TEST_ANCHOR_SCOPE["public_key"]
TEST_OWNER_KEY = Ed25519PublicKey.from_public_bytes(bytes.fromhex(TEST_ANCHOR))
CLASSIFICATION_RANK = {"PUBLIC": 0, "INTERNAL": 1, "CONFIDENTIAL": 2, "SECRET": 3}


def _load(path: str) -> dict:
    return json.loads((CORPUS / path).read_text(encoding="utf-8"))


def _digest(value: dict, excluded: set[str]) -> str:
    payload = {key: field for key, field in value.items() if key not in excluded}
    return "sha256:" + hashlib.sha256(rfc8785.dumps(payload)).hexdigest()


def _charter_errors(pair: dict) -> set[str]:
    charter = pair["charter"]
    team = pair["team"]
    errors: set[str] = set()
    if charter["digest"] != _digest(charter, {"digest", "signature", "state"}):
        errors.add("charter_digest")
    signature = charter["signature"]
    if signature["key_id"] != TEST_OWNER_KEY_ID or charter["tenant_id"] != TEST_ANCHOR_SCOPE["tenant_id"] or charter["grantor"] != TEST_ANCHOR_SCOPE["owner_id"]:
        errors.add("untrusted_key")
    else:
        raw_signature = base64.urlsafe_b64decode(signature["value"] + "==")
        try:
            TEST_OWNER_KEY.verify(
                raw_signature,
                b"SEIF-TEAM-CHARTER-v1\n" + bytes.fromhex(charter["digest"][7:]),
            )
        except (InvalidSignature, ValueError):
            errors.add("signature")
    if team["digest"] != _digest(team, {"digest"}):
        errors.add("team_digest")
    if team["charter_id"] != charter["charter_id"] or team["parent_charter_digest"] != charter["digest"]:
        errors.add("charter_binding")
    if team["tenant_id"] != charter["tenant_id"]:
        errors.add("tenant")
    if not set(team["roles"]).issubset(charter["allowed_roles"]):
        errors.add("role")
    if "grantee_roles" in charter and not set(team["roles"]).issubset(charter["grantee_roles"]):
        errors.add("grantee_role")
    if len(team["members"]) > charter["max_members"]:
        errors.add("member_limit")
    if not set(team["capabilities"]).issubset(charter["capability_ceiling"]):
        errors.add("capability")
    team_rank = CLASSIFICATION_RANK.get(team["classification"])
    ceiling_rank = CLASSIFICATION_RANK.get(charter["classification_ceiling"])
    if team_rank is None or ceiling_rank is None or team_rank > ceiling_rank:
        errors.add("classification")
    if team["objective_digest"] != pair["pinned_objective_digest"]:
        errors.add("objective_pin")
    try:
        created = datetime.fromisoformat(charter["created_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(charter["expires_at"].replace("Z", "+00:00"))
        now = datetime.fromisoformat(pair["now"].replace("Z", "+00:00"))
        team_created = datetime.fromisoformat(team["created_at"].replace("Z", "+00:00"))
    except ValueError:
        return errors | {"invalid_time"}
    if int((expires - created).total_seconds()) != charter["ttl_seconds"]:
        errors.add("ttl")
    if now >= expires:
        errors.add("expired")
    if team_created > expires:
        errors.add("team_after_expiry")
    if team_created < created:
        errors.add("team_before_charter")
    if charter["depth"] > charter["max_depth"]:
        errors.add("depth")
    if len(charter["state"]["teams_used"]) > charter["max_teams"]:
        errors.add("team_limit")
    if team["team_id"] not in charter["state"]["teams_used"]:
        errors.add("team_not_recorded")
    expected_teams = {
        receipt.get("team_id")
        for receipt in pair["receipts"]
        if receipt["result"] == "ok" and receipt["action"] in {"create_team", "adopt_team"}
    }
    if set(charter["state"]["teams_used"]) != expected_teams:
        errors.add("team_counter")
    expected_roles = {
        receipt.get("role_id")
        for receipt in pair["receipts"]
        if receipt["result"] == "ok" and receipt["action"] == "apply_role" and receipt.get("role_id")
    }
    if set(charter["state"]["roles_created"]) != expected_roles:
        errors.add("role_counter")
    expected_budget = sum(
        receipt.get("budget", 0)
        for receipt in pair["receipts"]
        if receipt["result"] == "ok"
    )
    if charter["state"]["budget_used"] != expected_budget:
        errors.add("budget_counter")
    expected_delegated_teams = sum(
        receipt.get("effective_limits", {}).get("teams", 0)
        for receipt in pair["receipts"]
        if receipt["result"] == "ok" and receipt["action"] == "delegate"
    )
    expected_delegated_budget = sum(
        receipt.get("effective_limits", {}).get("budget", receipt.get("budget", 0))
        for receipt in pair["receipts"]
        if receipt["result"] == "ok" and receipt["action"] == "delegate"
    )
    if charter["state"]["delegated_teams"] != expected_delegated_teams:
        errors.add("delegated_team_counter")
    if charter["state"]["delegated_budget"] != expected_delegated_budget:
        errors.add("delegated_budget_counter")
    if "grantee_executors" in charter and not set(team["members"]).issubset(charter["grantee_executors"]):
        errors.add("executor")
    if "parent_charter_id" not in charter and team["authorization_basis"] != "owner-charter":
        errors.add("authorization_basis")
    expected_lineage = [charter["charter_id"], team["team_id"]] if charter["depth"] == 0 else None
    if expected_lineage is not None and team["lineage"] != expected_lineage:
        errors.add("lineage")
    if team["parent_charter_digest"] != charter["digest"]:
        errors.add("team_parent_digest")

    receipts = pair["receipts"]
    previous = None
    previous_at = None
    revoked_seen = False
    creating_receipt_at = None
    derived_status = "active"
    revocation_digest = None
    for sequence, receipt in enumerate(receipts, start=1):
        try:
            receipt_at = datetime.fromisoformat(receipt["at"].replace("Z", "+00:00"))
        except ValueError:
            errors.add("invalid_time")
            receipt_at = None
        if receipt_at is not None:
            if not receipt["at"].endswith("Z") or receipt_at < created or receipt_at > now:
                errors.add("receipt_time")
            if previous_at is not None and receipt_at < previous_at:
                errors.add("receipt_time_order")
            previous_at = receipt_at
        if revoked_seen:
            errors.add("receipt_after_revoke")
        if receipt["sequence"] != sequence:
            errors.add("sequence")
        if receipt["charter_id"] != charter["charter_id"] or receipt["charter_digest"] != charter["digest"]:
            errors.add("receipt_charter")
        if receipt["tenant_id"] != charter["tenant_id"]:
            errors.add("receipt_tenant")
        if receipt["digest"] != _digest(receipt, {"digest"}):
            errors.add("receipt_digest")
        if previous is None:
            if "previous_receipt_digest" in receipt:
                errors.add("receipt_predecessor")
        elif receipt.get("previous_receipt_digest") != previous:
            errors.add("receipt_predecessor")
        if receipt["result"] == "ok" and receipt["action"] in {"create_team", "adopt_team"} and (
            receipt.get("team_id") != team["team_id"] or receipt.get("team_digest") != team["digest"]
        ):
            errors.add("receipt_team")
        if receipt["result"] == "ok" and receipt["action"] == "revoke":
            derived_status = "revoked"
            revocation_digest = receipt["digest"]
            revoked_seen = True
        if receipt["result"] == "ok" and receipt["action"] in {"create_team", "adopt_team"} and receipt.get("team_id") == team["team_id"]:
            creating_receipt_at = receipt.get("at")
        previous = receipt["digest"]
    trusted_head = pair.get("trusted_receipt_head")
    if trusted_head != previous or trusted_head != charter["state"]["last_receipt_digest"]:
        errors.add("receipt_head")
    checkpoint_at = datetime.fromisoformat(pair["checkpoint_at"].replace("Z", "+00:00"))
    age = (now - checkpoint_at).total_seconds()
    if age < 0 or age > pair["max_checkpoint_age_seconds"]:
        errors.add("stale_checkpoint")
    if derived_status == "revoked":
        errors.add("revoked")
    elif now >= expires:
        derived_status = "expired"
    if charter["state"]["status"] != derived_status:
        errors.add("state_projection")
    if derived_status == "revoked" and charter["state"].get("revocation_receipt_digest") != revocation_digest:
        errors.add("state_projection")
    if creating_receipt_at is not None and team["created_at"] != creating_receipt_at:
        errors.add("team_receipt_time")
    return errors


def test_team_charter_schema_and_standalone_corpus_vectors() -> None:
    schema = _load_schema()
    jsonschema.Draft202012Validator.check_schema(schema)
    validator = jsonschema.Draft202012Validator(schema, format_checker=jsonschema.FormatChecker())
    index = _load("index.json")

    referenced = set(index["valid"] + index["invalid"] + index["cross_document_invalid"] + index["cross_document_schema_invalid"])
    referenced.add(index["cross_document_valid"])
    delegation_valid = index["delegation_valid"] if isinstance(index["delegation_valid"], list) else [index["delegation_valid"]]
    referenced.update(delegation_valid)
    referenced.update(index["delegation_invalid"])
    corpus_files = {
        path.relative_to(CORPUS).as_posix()
        for path in CORPUS.rglob("*.json")
        if path.name != "index.json"
    }
    assert referenced == corpus_files, f"unreferenced={corpus_files - referenced}; missing={referenced - corpus_files}"
    assert index["outside_conformance_baseline"] is True
    assert index["test_only_trust_anchors"][TEST_OWNER_KEY_ID] == {
        "public_key": TEST_OWNER_KEY.public_bytes(Encoding.Raw, PublicFormat.Raw).hex(),
        "tenant_id": "tenant-example",
        "owner_id": "owner-example",
    }
    manifest = json.loads((ROOT / "corpus/protocol-conformance-manifest-v0.1.json").read_text(encoding="utf-8"))
    assert all(entry["id"] != index["id"] for entry in manifest["entries"])

    assert index["status"] == "candidate"
    assert index["outside_conformance_baseline"] is True
    for relative in index["valid"]:
        validator.validate(_load(relative))
    for relative in index["invalid"]:
        assert list(validator.iter_errors(_load(relative))), relative
    for relative in index["cross_document_schema_invalid"]:
        assert list(validator.iter_errors(_load(relative))), relative


def test_team_charter_cross_document_rules_and_signature_vectors() -> None:
    index = _load("index.json")
    assert _charter_errors(_load(index["cross_document_valid"])) == set()
    for relative in index["cross_document_invalid"]:
        expected = set(index["expected_errors"][relative])
        assert _charter_errors(_load(relative)) == expected, relative


def test_delegated_charter_vectors_and_empty_executor_allowlist() -> None:
    index = _load("index.json")
    valid_vectors = index["delegation_valid"] if isinstance(index["delegation_valid"], list) else [index["delegation_valid"]]
    for relative in valid_vectors:
        assert _delegation_errors(_load(relative)) == set(), relative
    for relative, expected in index["delegation_invalid"].items():
        assert _delegation_errors(_load(relative)) == set(expected), relative


def _delegation_errors(pair: dict) -> set[str]:
    errors: set[str] = set()
    chain = pair.get("charter_chain")
    if chain is None:
        root_parent = pair.get("parent")
        chain = [root_parent, pair["child"]] if root_parent is not None else [pair["child"]]
    if len(chain) < 2:
        return {"missing_parent"}
    root = chain[0]
    parent = chain[-2]
    child = chain[-1]
    if root["tenant_id"] != TEST_ANCHOR_SCOPE["tenant_id"] or root["grantor"] != TEST_ANCHOR_SCOPE["owner_id"]:
        errors.add("untrusted_key")
    if any(charter["signature"]["key_id"] != root["signature"]["key_id"] for charter in chain):
        errors.add("untrusted_key")
    for ancestor, descendant in pairwise(chain):
        errors.update(_delegation_link_errors(ancestor, descendant))
    lifecycle = pair.get(
        "lifecycle",
        {"now": "2026-01-01T00:00:01Z", "checkpoint_at": "2026-01-01T00:00:01Z", "max_checkpoint_age_seconds": 60},
    )
    receipts_by_id = pair.get("receipts_by_charter", {})
    heads_by_id = pair.get("trusted_heads_by_charter", {})
    for depth, charter in enumerate(chain):
        prefix = "root" if depth == 0 else "child" if depth == len(chain) - 1 else f"ancestor_{depth}"
        receipts = receipts_by_id.get(charter["charter_id"], pair.get("parent_receipts", []) if depth == len(chain) - 2 else pair.get("child_receipts", []) if depth == len(chain) - 1 else [])
        trusted_head = heads_by_id.get(charter["charter_id"], pair.get("trusted_parent_head") if depth == len(chain) - 2 else pair.get("trusted_child_head") if depth == len(chain) - 1 else None)
        errors.update(
            _lifecycle_errors(
                prefix,
                charter,
                receipts,
                trusted_head,
                lifecycle["now"],
                lifecycle["checkpoint_at"],
                lifecycle["max_checkpoint_age_seconds"],
            )
        )
        if charter["state"]["status"] == "revoked":
            errors.add(f"{prefix}_revoked")
        elif datetime.fromisoformat(lifecycle["now"].replace("Z", "+00:00")) >= datetime.fromisoformat(charter["expires_at"].replace("Z", "+00:00")):
            errors.add(f"{prefix}_expired")
    if parent["digest"] != _digest(parent, {"digest", "signature", "state"}):
        errors.add("parent_digest")
    if child.get("parent_charter_id") != parent["charter_id"] or child.get("parent_charter_digest") != parent["digest"]:
        errors.add("parent_binding")
    if child.get("grantor") != parent["charter_id"]:
        errors.add("grantor")
    if child["tenant_id"] != parent["tenant_id"]:
        errors.add("tenant")
    if child["depth"] != parent["depth"] + 1 or child["depth"] > child["max_depth"] or child["max_depth"] > parent["max_depth"]:
        errors.add("depth")
    parent_expires = datetime.fromisoformat(parent["expires_at"].replace("Z", "+00:00"))
    child_expires = datetime.fromisoformat(child["expires_at"].replace("Z", "+00:00"))
    if child_expires > parent_expires or child["ttl_seconds"] > parent["ttl_seconds"]:
        errors.add("expiry")
    parent_created = datetime.fromisoformat(parent["created_at"].replace("Z", "+00:00"))
    child_created = datetime.fromisoformat(child["created_at"].replace("Z", "+00:00"))
    if child_created < parent_created:
        errors.add("created_before_parent")
    if child["digest"] != _digest(child, {"digest", "signature", "state"}):
        errors.add("child_digest")
    team = pair.get("team")
    if team is not None:
        if team["charter_id"] != child["charter_id"] or team["tenant_id"] != child["tenant_id"]:
            errors.add("team_binding")
        if team["parent_charter_digest"] != child["digest"]:
            errors.add("team_parent_digest")
        if "grantee_executors" in child and not set(team["members"]).issubset(child["grantee_executors"]):
            errors.add("team_executor")
        if team["authorization_basis"] != "delegated-charter":
            errors.add("authorization_basis")
        if team["lineage"] != [charter["charter_id"] for charter in chain] + [team["team_id"]]:
            errors.add("lineage")
        if not set(team["roles"]).issubset(child["allowed_roles"]):
            errors.add("team_role")
        if not set(team["capabilities"]).issubset(child["capability_ceiling"]):
            errors.add("team_capability")
        if len(team["members"]) > child["max_members"]:
            errors.add("team_member_limit")
        if CLASSIFICATION_RANK.get(team["classification"], 99) > CLASSIFICATION_RANK.get(child["classification_ceiling"], -1):
            errors.add("team_classification")
        child_receipts = receipts_by_id.get(child["charter_id"], pair.get("child_receipts", []))
        create_receipt = next(
            (receipt for receipt in child_receipts if receipt["result"] == "ok" and receipt["action"] in {"create_team", "adopt_team"} and receipt.get("team_id") == team["team_id"]),
            None,
        )
        if create_receipt is None or create_receipt.get("team_digest") != team["digest"] or create_receipt.get("at") != team["created_at"]:
            errors.add("team_receipt")
    if not set(child["allowed_roles"]).issubset(parent["allowed_roles"]):
        errors.add("roles")
    if "grantee_roles" in parent and (
        "grantee_roles" not in child or not set(child["grantee_roles"]).issubset(parent["grantee_roles"])
    ):
        errors.add("grantee_roles")
    if not set(child["capability_ceiling"]).issubset(parent["capability_ceiling"]):
        errors.add("capabilities")
    if "grantee_executors" in parent and (
        "grantee_executors" not in child or not set(child["grantee_executors"]).issubset(parent["grantee_executors"])
    ):
        errors.add("executors")
    for limit in ("max_teams", "max_members", "budget"):
        if child.get(limit, 0) > parent.get(limit, 0):
            errors.add(limit)
    rank = CLASSIFICATION_RANK
    if rank.get(child["classification_ceiling"], 99) > rank.get(parent["classification_ceiling"], -1):
        errors.add("classification")
    for charter in chain:
        signature = charter["signature"]
        if signature["key_id"] != TEST_OWNER_KEY_ID:
            errors.add("untrusted_key")
            continue
        try:
            TEST_OWNER_KEY.verify(
                base64.urlsafe_b64decode(signature["value"] + "=="),
                b"SEIF-TEAM-CHARTER-v1\n" + bytes.fromhex(charter["digest"][7:]),
            )
        except (InvalidSignature, ValueError):
            errors.add("signature")
    return errors


def _lifecycle_errors(prefix: str, charter: dict, receipts: list, trusted_head: str | None, now_text: str, checkpoint_text: str, max_age: int) -> set[str]:
    errors: set[str] = set()
    try:
        now = datetime.fromisoformat(now_text.replace("Z", "+00:00"))
        created = datetime.fromisoformat(charter["created_at"].replace("Z", "+00:00"))
        expires = datetime.fromisoformat(charter["expires_at"].replace("Z", "+00:00"))
        checkpoint = datetime.fromisoformat(checkpoint_text.replace("Z", "+00:00"))
        receipt_times = [datetime.fromisoformat(item["at"].replace("Z", "+00:00")) for item in receipts]
    except ValueError:
        return {f"{prefix}_invalid_time"}
    if not all(value.endswith("Z") for value in [now_text, charter["created_at"], charter["expires_at"], checkpoint_text, *(item["at"] for item in receipts)]):
        errors.add(f"{prefix}_invalid_time")
    if any(right < left for left, right in pairwise(receipt_times)):
        errors.add(f"{prefix}_receipt_time_order")
    if any(at < created or at > now for at in receipt_times):
        errors.add(f"{prefix}_receipt_time")
    previous = None
    revoked_digest = None
    revoked_seen = False
    for sequence, receipt in enumerate(receipts, start=1):
        if receipt["sequence"] != sequence or receipt["charter_id"] != charter["charter_id"] or receipt["charter_digest"] != charter["digest"] or receipt["tenant_id"] != charter["tenant_id"]:
            errors.add(f"{prefix}_receipt_binding")
        if receipt.get("previous_receipt_digest") != previous:
            errors.add(f"{prefix}_receipt_chain")
        if revoked_seen:
            errors.add(f"{prefix}_receipt_after_revoke")
        if receipt["result"] == "ok" and receipt["action"] == "revoke":
            revoked_seen = True
            revoked_digest = receipt["digest"]
        if receipt["digest"] != _digest(receipt, {"digest"}):
            errors.add(f"{prefix}_receipt_digest")
        previous = receipt["digest"]
    if trusted_head != previous or trusted_head != charter["state"]["last_receipt_digest"]:
        errors.add(f"{prefix}_receipt_head")
    successful = [receipt for receipt in receipts if receipt["result"] == "ok"]
    teams_used = {receipt["team_id"] for receipt in successful if receipt["action"] in {"create_team", "adopt_team"} and receipt.get("team_id")}
    roles_created = {receipt["role_id"] for receipt in successful if receipt["action"] == "apply_role" and receipt.get("role_id")}
    budget_used = sum(receipt.get("budget", 0) for receipt in successful)
    delegated_teams = sum(receipt.get("effective_limits", {}).get("teams", 0) for receipt in successful if receipt["action"] == "delegate")
    delegated_budget = sum(receipt.get("effective_limits", {}).get("budget", receipt.get("budget", 0)) for receipt in successful if receipt["action"] == "delegate")
    state = charter["state"]
    if set(state["teams_used"]) != teams_used or set(state["roles_created"]) != roles_created or state["budget_used"] != budget_used or state["delegated_teams"] != delegated_teams or state["delegated_budget"] != delegated_budget:
        errors.add(f"{prefix}_counter_projection")
    age = (now - checkpoint).total_seconds()
    if age < 0 or age > max_age:
        errors.add(f"{prefix}_stale_checkpoint")
    derived_status = "revoked" if revoked_seen else "expired" if now >= expires else "active"
    if charter["state"]["status"] != derived_status:
        errors.add(f"{prefix}_state_projection")
    if derived_status == "revoked" and charter["state"].get("revocation_receipt_digest") != revoked_digest:
        errors.add(f"{prefix}_state_projection")
    return errors


def _delegation_link_errors(parent: dict, child: dict) -> set[str]:
    errors: set[str] = set()
    if child.get("parent_charter_id") != parent["charter_id"] or child.get("parent_charter_digest") != parent["digest"]:
        errors.add("parent_binding")
    if child.get("grantor") != parent["charter_id"]:
        errors.add("grantor")
    if child["tenant_id"] != parent["tenant_id"]:
        errors.add("tenant")
    if child["depth"] != parent["depth"] + 1 or child["depth"] > child["max_depth"] or child["max_depth"] > parent["max_depth"]:
        errors.add("depth")
    parent_created = datetime.fromisoformat(parent["created_at"].replace("Z", "+00:00"))
    child_created = datetime.fromisoformat(child["created_at"].replace("Z", "+00:00"))
    parent_expires = datetime.fromisoformat(parent["expires_at"].replace("Z", "+00:00"))
    child_expires = datetime.fromisoformat(child["expires_at"].replace("Z", "+00:00"))
    if child_created < parent_created:
        errors.add("created_before_parent")
    if child_expires > parent_expires or child["ttl_seconds"] > parent["ttl_seconds"]:
        errors.add("expiry")
    if int((child_expires - child_created).total_seconds()) != child["ttl_seconds"]:
        errors.add("child_ttl")
    if not set(child["allowed_roles"]).issubset(parent["allowed_roles"]):
        errors.add("roles")
    if "grantee_roles" in parent and ("grantee_roles" not in child or not set(child["grantee_roles"]).issubset(parent["grantee_roles"])):
        errors.add("grantee_roles")
    if not set(child["capability_ceiling"]).issubset(parent["capability_ceiling"]):
        errors.add("capabilities")
    if "grantee_executors" in parent and ("grantee_executors" not in child or not set(child["grantee_executors"]).issubset(parent["grantee_executors"])):
        errors.add("executors")
    for limit in ("max_teams", "max_members", "budget"):
        if child.get(limit, 0) > parent.get(limit, 0):
            errors.add(limit)
    if CLASSIFICATION_RANK.get(child["classification_ceiling"], 99) > CLASSIFICATION_RANK.get(parent["classification_ceiling"], -1):
        errors.add("classification")
    return errors


def test_receipt_digest_is_content_addressed_and_first_entry_has_no_parent() -> None:
    receipt = _load("valid/create-team-receipt.json")
    assert receipt["digest"] == _digest(receipt, {"digest"})
    assert receipt["sequence"] == 1
    assert "previous_receipt_digest" not in receipt


def test_second_receipt_binds_to_predecessor_digest() -> None:
    first = _load("valid/create-team-receipt.json")
    second = _load("valid/second-receipt.json")
    assert second["previous_receipt_digest"] == first["digest"]
    assert second["digest"] == _digest(second, {"digest"})


def _load_schema() -> dict:
    return json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
