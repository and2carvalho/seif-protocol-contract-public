"""Wire contract checks for the Engine's exact-scope asset resolver."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
SCHEMAS = ROOT / "docs" / "schemas"
REQUEST_PATH = SCHEMAS / "SEIF-ASSET-RESOLUTION-REQUEST-v1.json"
RESPONSE_PATH = SCHEMAS / "SEIF-ASSET-RESOLUTION-v1.json"
ASSET_REF = "seif-asset://ws_example/asset-example"
DIGEST = "sha256:" + "a" * 64


def _schemas():
    request = json.loads(REQUEST_PATH.read_text(encoding="utf-8"))
    response = json.loads(RESPONSE_PATH.read_text(encoding="utf-8"))
    return request, response


def _request():
    return {
        "schema": "seif.asset-resolution-request.v1",
        "asset_ref": ASSET_REF,
        "scope": {
            "workspace_id": "ws_example",
            "project_id": "project-1",
            "simulation_id": "simulation-1",
            "team_id": "team-1",
            "agent_id": "agent-1",
            "session_id": "session-1",
        },
    }


def _response(decision="ALLOW"):
    request = _request()
    denied = decision == "DENY"
    content = "asset body"
    asset = None if denied else {
        "asset_ref": ASSET_REF,
        "revision": DIGEST,
        "capture_digest": DIGEST,
        "media_type": "text/plain",
        "content_sha256": "sha256:" + "b" * 64,
        "content": content,
    }
    return {
        "schema": "seif.asset-resolution.v1",
        "request": request,
        "asset_ref": ASSET_REF,
        "revision": DIGEST,
        "capture_digest": DIGEST,
        "authorization": {
            "decision": decision,
            "decision_id": "assetdec_0123456789abcdef",
            "capability": "asset.resolve",
            "asset_ref": ASSET_REF,
            "revision": DIGEST,
            "capture_digest": DIGEST,
            "scope": request["scope"],
            "principal_id": "principal-ref-1",
            "session_reference": DIGEST,
            "grant_id": "grant-ref-1",
            "grant_revision": DIGEST,
            "grant_state": "ACTIVE" if not denied else "REVOKED",
            "revoked": denied,
            "exact_scope": not denied,
        },
        "source_authentication": {
            "status": "VERIFIED",
            "identity_source": "engine_auth_me",
            "principal_id": "principal-ref-1",
            "session_id": "session-1",
            "session_reference": DIGEST,
            "decision_id": "assetdec_0123456789abcdef",
            "identity_event_ref": "ref-identity-1",
            "authorization_event_ref": "ref-decision-1",
        },
        "asset": asset,
        "sources": [] if denied else [{
            "asset_ref": ASSET_REF,
            "revision": DIGEST,
            "capture_digest": DIGEST,
            "content_sha256": "sha256:" + "b" * 64,
            "locator": "seif-asset://ws_example/asset-example",
        }],
        "live": True,
        "status": "DENIED" if denied else "RESOLVED",
        "denial_reason": "grant_revoked" if denied else None,
    }


def test_schemas_are_valid_and_reference_each_other():
    jsonschema = pytest.importorskip("jsonschema")
    request, response = _schemas()
    jsonschema.Draft202012Validator.check_schema(request)
    jsonschema.Draft202012Validator.check_schema(response)
    assert response["properties"]["request"]["$ref"] == request["$id"]


@pytest.mark.parametrize("decision", ["ALLOW", "DENY"])
def test_response_schema_accepts_live_allow_and_revocation_deny(decision):
    jsonschema = pytest.importorskip("jsonschema")
    from jsonschema import RefResolver

    request_schema, response_schema = _schemas()
    resolver = RefResolver.from_schema(
        response_schema, store={request_schema["$id"]: request_schema}
    )
    jsonschema.Draft202012Validator(response_schema, resolver=resolver).validate(
        _response(decision)
    )


def test_scope_is_closed_and_requires_all_six_coordinates():
    jsonschema = pytest.importorskip("jsonschema")
    request_schema, _ = _schemas()
    request = _request()
    del request["scope"]["agent_id"]
    with pytest.raises(jsonschema.ValidationError):
        jsonschema.Draft202012Validator(request_schema).validate(request)


def test_missing_asset_deny_uses_null_coordinates_without_fabricated_digests():
    jsonschema = pytest.importorskip("jsonschema")
    from jsonschema import RefResolver

    request_schema, response_schema = _schemas()
    resolver = RefResolver.from_schema(
        response_schema, store={request_schema["$id"]: request_schema}
    )
    response = _response("DENY")
    response["revision"] = response["capture_digest"] = None
    response["authorization"]["revision"] = None
    response["authorization"]["capture_digest"] = None
    response["denial_reason"] = "asset_not_found"
    jsonschema.Draft202012Validator(response_schema, resolver=resolver).validate(response)
