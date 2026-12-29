"""Offline reference checks for the candidate SEIF-CONFIG-RULES-v1 corpus (070)."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from datetime import datetime
from pathlib import Path
from typing import Any

import jsonschema
import rfc8785
from referencing import Registry, Resource

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "070-config-rules"
ASSETS_SCHEMA_DIR = ROOT.parent / "seif-schema" / "experiments" / "config-assets"
RULES_SCHEMA_DIR = ROOT.parent / "seif-schema" / "experiments" / "config-rules"
CONTEXT_POLICY_SCHEMA_PATH = (
    ROOT.parent / "seif-schema" / "experiments" / "context-selection" / "context-policy.schema.json"
)
MANIFEST_PATH = ROOT / "corpus" / "protocol-conformance-manifest-v0.1.json"

MAX_ASSET_BYTES = 262_144
MAX_BUNDLE_BYTES = 1_048_576
MAX_SAFE_INTEGER = 9_007_199_254_740_991
MAX_AST_DEPTH = 4
MAX_AST_NODES = 32

TRUE = "TRUE"
FALSE = "FALSE"
UNKNOWN = "UNKNOWN"

SECRET_KEY_RE = re.compile(
    r"(?:TOKEN|PASSWORD|SECRET|PRIVATE|API_KEY|DSN|DATABASE_URL|ACCESS_KEY|SIGNING_KEY)",
    re.I,
)
SECRET_VALUE_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
ABS_UNIX_PATH_RE = re.compile(r"^/[A-Za-z0-9_.-]+")
ABS_WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")

FACT_CATALOG: dict[str, dict[str, Any]] = {
    "cycle.state": {
        "type": "enum",
        "values": {"active", "closing", "parked", "none"},
        "epistemic_origin": "observed",
    },
    "host.free_memory_pct": {
        "type": "int",
        "min": 0,
        "max": 100,
        "epistemic_origin": "observed",
    },
    "workspace.pin_drift_count": {
        "type": "int",
        "min": 0,
        "max": MAX_SAFE_INTEGER,
        "epistemic_origin": "observed",
    },
    "runtime.mode": {
        "type": "enum",
        "values": {"dev", "build"},
        "epistemic_origin": "observed",
    },
    "room.agent_count": {
        "type": "int",
        "min": 0,
        "max": MAX_SAFE_INTEGER,
        "epistemic_origin": "declared",
    },
}

ALLOWED_OPS = {"eq", "ne", "lt", "lte", "gt", "gte", "in"}
ALLOWED_EFFECT_KINDS = {"select_preset", "cap_max_agents", "deny_spawn"}
GRANT_LIKE_KEYS = {"capability", "capabilities", "scope", "scopes", "grant", "grants", "tool", "tools"}


def _strict_loads(raw: str, *, allow_floats: bool = False) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("R1 duplicate-key")
            result[key] = value
        return result

    def integer(token: str) -> int:
        value = int(token)
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("R1 unsafe-integer")
        return value

    def reject_float(token: str) -> Any:
        raise ValueError(f"R1 float-forbidden:{token}")

    def constant(token: str) -> Any:
        raise ValueError(f"R1 non-finite-number:{token}")

    kwargs: dict[str, Any] = {
        "object_pairs_hook": pairs,
        "parse_int": integer,
        "parse_constant": constant,
    }
    if not allow_floats:
        kwargs["parse_float"] = reject_float
    return json.loads(raw, **kwargs)


def _jcs(value: Any) -> bytes:
    return rfc8785.dumps(value)


def _sha256_jcs(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_jcs(value)).hexdigest()


def _read_strict_json(
    path: Path, max_bytes: int = MAX_BUNDLE_BYTES, *, allow_floats: bool = False
) -> Any:
    if path.stat().st_size > max_bytes:
        raise ValueError("R1 size-limit")
    raw = path.read_bytes()
    if len(raw) > max_bytes:
        raise ValueError("R1 size-limit")
    return _strict_loads(raw.decode("utf-8"), allow_floats=allow_floats)


def _check_no_secrets_or_paths(value: Any) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, str) and child and SECRET_KEY_RE.search(key):
                raise ValueError("R1 secret-literal")
            _check_no_secrets_or_paths(child)
    elif isinstance(value, list):
        for child in value:
            _check_no_secrets_or_paths(child)
    elif isinstance(value, str):
        if SECRET_VALUE_RE.search(value):
            raise ValueError("R1 secret-value")
        if ABS_UNIX_PATH_RE.match(value) or ABS_WIN_PATH_RE.match(value):
            raise ValueError("R1 absolute-host-path")


def _check_no_floats(value: Any) -> None:
    if isinstance(value, float):
        raise ValueError("R1 float-forbidden")
    if isinstance(value, dict):
        for child in value.values():
            _check_no_floats(child)
    elif isinstance(value, list):
        for child in value:
            _check_no_floats(child)


def _load_validators() -> dict[str, jsonschema.Draft202012Validator]:
    all_schemas = [
        json.loads(p.read_text(encoding="utf-8"))
        for p in sorted(ASSETS_SCHEMA_DIR.glob("*.schema.json"))
        + sorted(RULES_SCHEMA_DIR.glob("*.schema.json"))
    ]
    registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in all_schemas)
    checker = jsonschema.Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _, val: type(val) is int and abs(val) <= MAX_SAFE_INTEGER
    )
    validator_cls = jsonschema.validators.extend(
        jsonschema.Draft202012Validator, type_checker=checker
    )

    def make(path: Path) -> jsonschema.Draft202012Validator:
        schema = json.loads(path.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(schema)
        return validator_cls(schema, registry=registry)

    return {
        "bundle": make(ASSETS_SCHEMA_DIR / "config-bundle-v1.schema.json"),
        "resolution": make(ASSETS_SCHEMA_DIR / "config-resolution-v1.schema.json"),
        "switch": make(ASSETS_SCHEMA_DIR / "config-switch-event-v1.schema.json"),
        "rule": make(RULES_SCHEMA_DIR / "config-rule-v1.schema.json"),
        "rule_set": make(RULES_SCHEMA_DIR / "config-rule-set-v1.schema.json"),
        "facts_snapshot": make(RULES_SCHEMA_DIR / "config-facts-snapshot-v1.schema.json"),
        "policy": make(CONTEXT_POLICY_SCHEMA_PATH),
    }


def _source_index() -> dict[tuple[str, str, str], Path]:
    return {
        ("context-policy", "product/default-policy", "1.0.0"): CORPUS / "sources" / "context-policy-product.json",
        ("context-policy", "workspace/default-policy", "1.0.0"): CORPUS / "sources" / "context-policy-workspace.json",
    }


def _narrow_context_policy(parent: dict[str, Any], child: dict[str, Any]) -> dict[str, Any]:
    parent_verbs = parent["verbs"]
    child_verbs = child["verbs"]
    if not set(child_verbs).issubset(parent_verbs):
        raise ValueError("R7 verb-widening")
    merged: dict[str, Any] = {}
    for verb, c_rule in child_verbs.items():
        p_rule = parent_verbs[verb]
        merged[verb] = {
            "expand": bool(c_rule["expand"] and p_rule["expand"]),
            "budget": min(c_rule["budget"], p_rule["budget"]),
            "max_age_seconds": min(c_rule["max_age_seconds"], p_rule["max_age_seconds"]),
            "min_relevance": max(c_rule["min_relevance"], p_rule["min_relevance"]),
            "layer_limits": {
                k: min(
                    c_rule["layer_limits"].get(k, MAX_SAFE_INTEGER),
                    p_rule["layer_limits"].get(k, MAX_SAFE_INTEGER),
                )
                for k in set(c_rule["layer_limits"]) | set(p_rule["layer_limits"])
            },
            "required_layers": sorted(
                set(c_rule["required_layers"]) | set(p_rule["required_layers"]),
                key=lambda item: item.encode("utf-8"),
            ),
        }
    return {"verbs": merged}


def _resolve_bundle(
    bundle: dict[str, Any],
    validators: dict[str, jsonschema.Draft202012Validator],
    source_index: dict[tuple[str, str, str], Path],
    *,
    preset_override: str | None = None,
    rule_cap_max_agents: int | None = None,
    rule_cap_source: str | None = None,
    facts_digest: str | None = None,
) -> dict[str, Any]:
    if len(_jcs(bundle)) > MAX_BUNDLE_BYTES:
        raise ValueError("R1 bundle-size-limit")
    _check_no_secrets_or_paths(bundle)
    if list(validators["bundle"].iter_errors(bundle)):
        raise ValueError("R7 bundle-schema-invalid")

    layers = bundle["layers"]
    host_limits = layers[1].get("host_hard_limits")
    host_declared = host_limits is not None
    host_max = host_limits["max_agents"] if host_declared else None
    allowed_clients = (
        set(host_limits.get("allowed_clients", []))
        if host_declared and "allowed_clients" in host_limits
        else None
    )
    allowed_models = (
        set(host_limits.get("allowed_models", []))
        if host_declared and "allowed_models" in host_limits
        else None
    )

    effective_policy: dict[str, Any] | None = None
    authority_cap_max_agents: int | None = host_max
    perception_interval: int | None = None
    perception_validity: int | None = None
    guru_context_budget: int | str | None = None
    merged_presets: dict[str, dict[str, Any]] = {}
    active_preset_id: str | None = None
    role_overrides: dict[str, dict[str, Any]] = {}
    guru_overrides: dict[str, Any] = {}
    provenance: dict[str, dict[str, Any]] = {}

    if host_declared:
        provenance["host_hard_limits.max_agents"] = {
            "value": host_max,
            "class": "host_hard_limit",
            "winning_layer": "host",
            "source_ref": "SEIF-REGISTRY-v1#/host_hard_limits/max_agents",
            "rule_applied": "host_only",
        }
    else:
        provenance["host_hard_limits"] = {
            "state": "undeclared",
            "class": "host_hard_limit",
            "source_ref": "SEIF-REGISTRY-v1#/host_hard_limits",
            "rule_applied": "no_host_ceiling",
        }

    for layer in layers:
        level = layer["level"]
        if "authority" in layer:
            auth = layer["authority"]
            if "context_policy" in auth:
                pol_ref = auth["context_policy"]
                key = (pol_ref["kind"], pol_ref["id"], pol_ref["version"])
                pol_doc = _read_strict_json(source_index[key], MAX_ASSET_BYTES, allow_floats=True)
                if _sha256_jcs(pol_doc) != pol_ref["digest"]:
                    raise ValueError("R7 digest-mismatch")
                if list(validators["policy"].iter_errors(pol_doc)):
                    raise ValueError("R7 invalid-policy")
                effective_policy = (
                    {"verbs": pol_doc["verbs"]}
                    if effective_policy is None
                    else _narrow_context_policy(effective_policy, pol_doc)
                )
            if "max_agents_ceiling" in auth:
                ceil = auth["max_agents_ceiling"]
                authority_cap_max_agents = (
                    ceil if authority_cap_max_agents is None else min(authority_cap_max_agents, ceil)
                )
            if "perception" in auth:
                perc = auth["perception"]
                if "interval_seconds" in perc:
                    val = perc["interval_seconds"]
                    perception_interval = val if perception_interval is None else max(perception_interval, val)
                if "validity_seconds" in perc:
                    val = perc["validity_seconds"]
                    perception_validity = val if perception_validity is None else min(perception_validity, val)
            if "guru_context_budget" in auth:
                guru_context_budget = auth["guru_context_budget"]

        if "preference" in layer:
            pref = layer["preference"]
            for preset in pref.get("presets", []):
                merged_presets[preset["id"]] = copy.deepcopy(preset)
            if "active_preset" in pref:
                active_preset_id = pref["active_preset"]
                provenance["preference.active_preset"] = {
                    "value": active_preset_id,
                    "class": "preference",
                    "winning_layer": level,
                    "source_ref": f"layer:{level}#preference.active_preset",
                    "rule_applied": "override_lww",
                }
            for r_name, r_val in pref.get("roles", {}).items():
                role_overrides.setdefault(r_name, {}).update(r_val)
            if "guru" in pref:
                guru_overrides.update(pref["guru"])

    if preset_override is not None:
        if preset_override not in merged_presets:
            raise ValueError("R7 unknown-target-preset")
        active_preset_id = preset_override
        provenance["preference.active_preset"] = {
            "value": active_preset_id,
            "class": "preference",
            "winning_layer": "workspace",
            "source_ref": f"rule-select:{active_preset_id}",
            "rule_applied": "rule_select_preset",
        }

    assert effective_policy is not None
    assert active_preset_id is not None and active_preset_id in merged_presets
    active_preset = merged_presets[active_preset_id]

    effective_roles = copy.deepcopy(active_preset["roles"])
    for r_name, r_override in role_overrides.items():
        effective_roles.setdefault(r_name, {}).update(r_override)
    for r_cfg in effective_roles.values():
        if allowed_clients is not None and "client" in r_cfg and r_cfg["client"] not in allowed_clients:
            raise ValueError("R7 client-not-in-allowlist")
        if allowed_models is not None and "model" in r_cfg and r_cfg["model"] not in allowed_models:
            raise ValueError("R7 model-not-in-allowlist")

    effective_guru = copy.deepcopy(active_preset.get("guru", {}))
    effective_guru.update(guru_overrides)

    preset_max = active_preset["max_agents"]
    if host_max is not None and preset_max > host_max:
        raise ValueError("R7 preset-exceeds-host-limit")
    if authority_cap_max_agents is not None and preset_max > authority_cap_max_agents:
        raise ValueError("R7 preset-exceeds-authority-limit")

    terms = [t for t in (host_max, authority_cap_max_agents, rule_cap_max_agents, preset_max) if t is not None]
    effective_max_agents = min(terms)

    if rule_cap_max_agents is not None:
        provenance["rule_cap_max_agents"] = {
            "value": rule_cap_max_agents,
            "class": "authority_capacity",
            "winning_layer": "workspace",
            "source_ref": rule_cap_source or "rule:cap_max_agents",
            "rule_applied": "rule_cap_max_agents",
        }

    if rule_cap_max_agents is not None and effective_max_agents == rule_cap_max_agents and rule_cap_max_agents < preset_max:
        eff_source = rule_cap_source or "rule:cap_max_agents"
        eff_rule = "rule_cap_max_agents"
    else:
        eff_source = f"preset:{active_preset_id}"
        eff_rule = "narrow_min"

    provenance["effective.max_agents"] = {
        "value": effective_max_agents,
        "class": "authority_capacity",
        "winning_layer": "workspace",
        "source_ref": eff_source,
        "rule_applied": eff_rule,
    }

    authority_state: dict[str, Any] = {
        "context_policy": effective_policy,
        "default_items": [],
        "max_agents_ceiling": authority_cap_max_agents,
        "effective_max_agents": effective_max_agents,
        "perception": {
            "interval_seconds": perception_interval,
            "validity_seconds": perception_validity,
        },
        "guru_context_budget": guru_context_budget,
    }
    if rule_cap_max_agents is not None:
        authority_state["rule_cap_max_agents"] = rule_cap_max_agents

    preference_state = {
        "active_preset": active_preset_id,
        "roles": effective_roles,
        "guru": effective_guru,
        "extensions": {},
    }
    effective_state: dict[str, Any] = {
        "max_agents": effective_max_agents,
        "authority": authority_state,
        "preference": preference_state,
    }
    if host_declared:
        effective_state["host_hard_limits"] = {
            k: v for k, v in host_limits.items() if k in {"max_agents", "allowed_clients", "allowed_models"}
        }

    resolution: dict[str, Any] = {
        "schema": "seif.config-resolution.v1",
        "authority_digest": _sha256_jcs(authority_state),
        "effective_digest": _sha256_jcs(effective_state),
        "clamped": False,
        "clamped_fields": [],
        "effective": effective_state,
        "provenance": provenance,
    }
    if facts_digest is not None:
        resolution["facts_digest"] = facts_digest
    validators["resolution"].validate(resolution)
    return resolution


def _validate_operand(fact_id: str, op: str, value: Any) -> None:
    meta = FACT_CATALOG[fact_id]
    if op in {"lt", "lte", "gt", "gte"} and meta["type"] != "int":
        raise ValueError("R2 relational-op-on-non-int")

    def check_scalar(item: Any) -> None:
        if isinstance(item, float):
            raise ValueError("R1 float-forbidden")
        if meta["type"] == "int":
            if type(item) is not int or abs(item) > MAX_SAFE_INTEGER:
                raise ValueError("R2 expected-safe-int-operand")
            if item < meta["min"] or item > meta["max"]:
                raise ValueError("R2 int-operand-out-of-range")
        elif meta["type"] == "enum":
            if not isinstance(item, str) or item not in meta["values"]:
                raise ValueError("R2 enum-operand-out-of-range")

    if op == "in":
        if not isinstance(value, list) or not value:
            raise ValueError("R2 in-requires-nonempty-array")
        for elem in value:
            check_scalar(elem)
    else:
        if isinstance(value, list):
            raise ValueError("R2 scalar-op-received-array")
        check_scalar(value)


def _inspect_ast(node: Any) -> tuple[int, int, set[str]]:
    if not isinstance(node, dict):
        raise ValueError("R2 ast-node-not-object")
    if "fact" in node:
        if set(node.keys()) != {"fact", "op", "value"}:
            raise ValueError("R2 invalid-leaf-keys")
        fact_id = node["fact"]
        if not isinstance(fact_id, str) or fact_id not in FACT_CATALOG:
            raise ValueError(f"R5 unknown-fact:{fact_id}")
        op = node["op"]
        if not isinstance(op, str) or op not in ALLOWED_OPS:
            raise ValueError(f"R2 invalid-op:{op}")
        _validate_operand(fact_id, op, node["value"])
        return 1, 1, {fact_id}
    if "not" in node:
        if set(node.keys()) != {"not"}:
            raise ValueError("R2 invalid-not-keys")
        d, n, facts = _inspect_ast(node["not"])
        return 1 + d, 1 + n, facts
    if "all" in node or "any" in node:
        key = "all" if "all" in node else "any"
        if set(node.keys()) != {key}:
            raise ValueError(f"R2 invalid-{key}-keys")
        children = node[key]
        if not isinstance(children, list) or not children:
            raise ValueError(f"R2 empty-{key}")
        max_d = 0
        total_n = 1
        facts: set[str] = set()
        for child in children:
            cd, cn, cf = _inspect_ast(child)
            max_d = max(max_d, cd)
            total_n += cn
            facts |= cf
        return 1 + max_d, total_n, facts
    raise ValueError("R2 unknown-ast-combinator")


def _validate_rule(rule: Any, validators: dict[str, jsonschema.Draft202012Validator]) -> None:
    if not isinstance(rule, dict):
        raise ValueError("R2 rule-not-object")
    if len(_jcs(rule)) > MAX_ASSET_BYTES:
        raise ValueError("R1 rule-size-limit")
    _check_no_floats(rule)
    _check_no_secrets_or_paths(rule)

    if "on_unknown" not in rule:
        raise ValueError("R3 missing-on-unknown")
    if rule["on_unknown"] not in {"skip", "apply"}:
        raise ValueError("R3 invalid-on-unknown")

    effect = rule.get("effect")
    if not isinstance(effect, dict) or effect.get("kind") not in ALLOWED_EFFECT_KINDS:
        raise ValueError("R4 forbidden-or-unknown-effect")
    if any(k in GRANT_LIKE_KEYS for k in effect):
        raise ValueError("R4 effect-grants-authority")

    if "cooldown_seconds" not in rule or type(rule["cooldown_seconds"]) is not int or rule["cooldown_seconds"] < 0:
        raise ValueError("R8 invalid-cooldown-seconds")

    depth, count, referenced_facts = _inspect_ast(rule.get("condition"))
    if depth > MAX_AST_DEPTH:
        raise ValueError(f"R2 ast-depth-exceeded:{depth}")
    if count > MAX_AST_NODES:
        raise ValueError(f"R2 ast-nodes-exceeded:{count}")

    if effect["kind"] == "select_preset":
        if rule["on_unknown"] != "skip":
            raise ValueError("R3 select-preset-on-unknown-must-be-skip")
        for fid in referenced_facts:
            if FACT_CATALOG[fid]["epistemic_origin"] == "declared":
                raise ValueError(f"R5 declared-fact-in-select-preset:{fid}")

    if list(validators["rule"].iter_errors(rule)):
        raise ValueError("R2 rule-schema-invalid")


def _k3_not(val: str) -> str:
    if val == TRUE:
        return FALSE
    if val == FALSE:
        return TRUE
    return UNKNOWN


def _k3_and(lhs: str, rhs: str) -> str:
    if lhs == FALSE or rhs == FALSE:
        return FALSE
    if lhs == UNKNOWN or rhs == UNKNOWN:
        return UNKNOWN
    return TRUE


def _k3_or(lhs: str, rhs: str) -> str:
    if lhs == TRUE or rhs == TRUE:
        return TRUE
    if lhs == UNKNOWN or rhs == UNKNOWN:
        return UNKNOWN
    return FALSE


def _eval_ast_k3(node: dict[str, Any], facts: dict[str, dict[str, Any]]) -> str:
    if "fact" in node:
        entry = facts.get(node["fact"])
        if entry is None or entry["state"] == "unknown":
            return UNKNOWN
        actual = entry["value"]
        op = node["op"]
        target = node["value"]
        if op == "eq":
            ok = actual == target
        elif op == "ne":
            ok = actual != target
        elif op == "lt":
            ok = actual < target
        elif op == "lte":
            ok = actual <= target
        elif op == "gt":
            ok = actual > target
        elif op == "gte":
            ok = actual >= target
        elif op == "in":
            ok = actual in target
        else:
            raise ValueError(f"R2 invalid-op:{op}")
        return TRUE if ok else FALSE
    if "not" in node:
        return _k3_not(_eval_ast_k3(node["not"], facts))
    if "all" in node:
        acc = TRUE
        for child in node["all"]:
            acc = _k3_and(acc, _eval_ast_k3(child, facts))
        return acc
    if "any" in node:
        acc = FALSE
        for child in node["any"]:
            acc = _k3_or(acc, _eval_ast_k3(child, facts))
        return acc
    raise ValueError("R2 unknown-ast-combinator")


def _validate_facts_snapshot(
    snapshot: dict[str, Any], validators: dict[str, jsonschema.Draft202012Validator]
) -> str:
    if len(_jcs(snapshot)) > MAX_ASSET_BYTES:
        raise ValueError("R1 snapshot-size-limit")
    _check_no_floats(snapshot)
    _check_no_secrets_or_paths(snapshot)
    facts = snapshot.get("facts", {})
    if isinstance(facts, dict):
        for fid, entry in facts.items():
            if fid not in FACT_CATALOG:
                raise ValueError(f"R5 unknown-fact-in-snapshot:{fid}")
            if isinstance(entry, dict) and entry.get("epistemic_origin") != FACT_CATALOG[fid]["epistemic_origin"]:
                raise ValueError(f"R5 wrong-epistemic-origin:{fid}")
    if list(validators["facts_snapshot"].iter_errors(snapshot)):
        raise ValueError("R5 invalid-facts-snapshot")
    return _sha256_jcs(snapshot)


def _evaluate_rule_eval_case(
    case: dict[str, Any],
    validators: dict[str, jsonschema.Draft202012Validator],
    source_index: dict[tuple[str, str, str], Path],
) -> dict[str, Any]:
    bundle = case["bundle"]
    rule_set = case["rule_set"]
    snapshot = case["facts_snapshot"]
    eval_point = case.get("evaluation_point", "on_spawn")
    eval_at_str = case.get("eval_at", snapshot["captured_at"])
    eval_at = datetime.fromisoformat(eval_at_str.replace("Z", "+00:00"))
    last_applied_map: dict[str, str] = case.get("last_applied_at", {})

    if len(_jcs(rule_set)) > MAX_BUNDLE_BYTES:
        raise ValueError("R1 rule-set-size-limit")
    _check_no_floats(rule_set)
    _check_no_secrets_or_paths(rule_set)

    rules = rule_set.get("rules", [])
    seen_ids: set[str] = set()
    for rule in rules:
        _validate_rule(rule, validators)
        rid = rule["id"]
        if rid in seen_ids:
            raise ValueError(f"R6 duplicate-rule-id:{rid}")
        seen_ids.add(rid)

    if list(validators["rule_set"].iter_errors(rule_set)):
        raise ValueError("R2 rule-set-schema-invalid")

    facts_digest = _validate_facts_snapshot(snapshot, validators)
    facts = snapshot["facts"]

    baseline_res = _resolve_bundle(bundle, validators, source_index, facts_digest=facts_digest)
    baseline_preset = baseline_res["effective"]["preference"]["active_preset"]
    workspace_id = bundle.get("project", {}).get("workspace_id", "")

    ordered_rules = sorted(rules, key=lambda r: (r["priority"], r["id"].encode("utf-8")))
    firing_rules: list[dict[str, Any]] = []
    suppressed_by_cooldown: list[str] = []
    k3_results: dict[str, str] = {}

    for rule in ordered_rules:
        if not rule.get("enabled", True):
            continue
        allowed_points = rule.get("evaluation_points", ["on_spawn", "on_cycle_change", "on_daemon_tick"])
        if eval_point not in allowed_points:
            continue
        rid = rule["id"]
        if rid in last_applied_map:
            prev_dt = datetime.fromisoformat(last_applied_map[rid].replace("Z", "+00:00"))
            elapsed_seconds = (eval_at - prev_dt).total_seconds()
            if elapsed_seconds < rule["cooldown_seconds"]:
                suppressed_by_cooldown.append(rid)
                continue
        truth = _eval_ast_k3(rule["condition"], facts)
        k3_results[rid] = truth
        fires = truth == TRUE or (truth == UNKNOWN and rule["on_unknown"] == "apply")
        if fires:
            firing_rules.append(rule)

    deny_rules = [r for r in firing_rules if r["effect"]["kind"] == "deny_spawn"]
    spawn_allowed = len(deny_rules) == 0

    cap_rules = [r for r in firing_rules if r["effect"]["kind"] == "cap_max_agents"]
    rule_cap_max_agents: int | None = None
    rule_cap_source: str | None = None
    if cap_rules:
        min_rule = min(cap_rules, key=lambda r: (r["effect"]["max_agents"], r["priority"], r["id"].encode("utf-8")))
        rule_cap_max_agents = min_rule["effect"]["max_agents"]
        rule_cap_source = f"rule:{min_rule['id']}"

    select_rules = [r for r in firing_rules if r["effect"]["kind"] == "select_preset"]
    selected_preset: str | None = None
    if select_rules:
        top_priority = min(r["priority"] for r in select_rules)
        top_selects = [r for r in select_rules if r["priority"] == top_priority]
        targets = {r["effect"]["preset_id"] for r in top_selects}
        if len(targets) > 1:
            # Fail closed: preserve previous state unchanged.
            raise ValueError(f"R6 conflicting-select-preset:{sorted(targets)}")
        selected_preset = next(iter(targets))

    target_res = _resolve_bundle(
        bundle,
        validators,
        source_index,
        preset_override=selected_preset,
        rule_cap_max_agents=rule_cap_max_agents,
        rule_cap_source=rule_cap_source,
        facts_digest=facts_digest,
    )

    switch_event: dict[str, Any] | None = None
    if selected_preset is not None and selected_preset != baseline_preset:
        widens_agents = target_res["effective"]["max_agents"] > baseline_res["effective"]["max_agents"]
        matched_consent: str | None = None
        if widens_agents:
            for grant in case.get("consent_grants", []):
                ref = grant.get("consent_ref", "")
                if (
                    isinstance(ref, str)
                    and ref
                    and grant.get("workspace_id") == workspace_id
                    and grant.get("before_authority_digest") == baseline_res["authority_digest"]
                    and grant.get("after_authority_digest") == target_res["authority_digest"]
                    and grant.get("target_preset", selected_preset) == selected_preset
                ):
                    matched_consent = ref
                    break
            if not matched_consent:
                raise ValueError("R7 select-preset-widens-without-consent")

        switch_event = {
            "schema": "seif.config-switch-event.v1",
            "event_id": case.get("event_id", f"evt-rule-{selected_preset}"),
            "event_type": "rule_switch",
            "actor": case.get("actor", "runtime:config-rules"),
            "workspace_id": workspace_id,
            "before_authority_digest": baseline_res["authority_digest"],
            "after_authority_digest": target_res["authority_digest"],
            "before_effective_digest": baseline_res["effective_digest"],
            "after_effective_digest": target_res["effective_digest"],
            "before_max_agents": baseline_res["effective"]["max_agents"],
            "after_max_agents": target_res["effective"]["max_agents"],
            "trigger": "rule_eval",
            "clamped": False,
            "facts_digest": facts_digest,
            "at": eval_at_str,
        }
        if matched_consent:
            switch_event["consent_ref"] = matched_consent
        if list(validators["switch"].iter_errors(switch_event)):
            raise ValueError("R9 invalid-switch-event")

    return {
        "baseline": baseline_res,
        "resolution": target_res,
        "facts_digest": facts_digest,
        "spawn_allowed": spawn_allowed,
        "deny_reasons": [r["effect"]["reason"] for r in deny_rules],
        "rule_cap_max_agents": rule_cap_max_agents,
        "selected_preset": selected_preset,
        "switch_event": switch_event,
        "suppressed_by_cooldown": suppressed_by_cooldown,
        "k3_results": k3_results,
    }


def _evaluate_vector(path: Path, validators: dict[str, jsonschema.Draft202012Validator]) -> dict[str, Any]:
    case = _read_strict_json(path, MAX_BUNDLE_BYTES, allow_floats=False)
    if case["kind"] != "rule-eval":
        raise AssertionError(f"unknown vector kind: {case['kind']}")
    return _evaluate_rule_eval_case(case, validators, _source_index())


def test_valid_config_rules_vectors() -> None:
    validators = _load_validators()
    index = _read_strict_json(CORPUS / "index.json")
    assert index["id"] == "070-config-rules"
    assert index["status"] == "candidate"

    for relative in index["valid"]:
        outcome = _evaluate_vector(CORPUS / relative, validators)
        res = outcome["resolution"]
        if relative == "valid/memory-pressure-downgrade-preset.json":
            assert res["effective"]["preference"]["active_preset"] == "brainstorm"
            assert res["effective"]["max_agents"] == 4
            assert outcome["switch_event"] is not None
            assert outcome["switch_event"]["event_type"] == "rule_switch"
            assert outcome["switch_event"]["trigger"] == "rule_eval"
            assert outcome["switch_event"]["facts_digest"] == outcome["facts_digest"]
            assert "consent_ref" not in outcome["switch_event"]
        elif relative == "valid/unknown-fact-on-unknown-skip.json":
            assert outcome["k3_results"]["mem-pressure-brainstorm"] == UNKNOWN
            assert res["effective"]["preference"]["active_preset"] == "corrido"
            assert res["effective"]["max_agents"] == 7
            assert outcome["switch_event"] is None
        elif relative == "valid/cap-max-agents-min-composition.json":
            assert outcome["rule_cap_max_agents"] == 3
            assert res["effective"]["max_agents"] == 3
            assert res["facts_digest"] == outcome["facts_digest"]
            assert res["provenance"]["rule_cap_max_agents"]["value"] == 3
        elif relative == "valid/select-preset-widens-with-consent.json":
            assert res["effective"]["preference"]["active_preset"] == "corrido"
            assert res["effective"]["max_agents"] == 7
            assert outcome["switch_event"] is not None
            assert outcome["switch_event"]["consent_ref"] == "consent-13-plain-b-rule-001"
        elif relative == "valid/k3-and-deny-spawn-composition.json":
            assert outcome["k3_results"]["false-and-unknown-noop"] == FALSE
            assert outcome["k3_results"]["true-or-unknown-deny-spawn"] == TRUE
            assert outcome["spawn_allowed"] is False
            assert outcome["rule_cap_max_agents"] == 4


def test_invalid_config_rules_vectors() -> None:
    validators = _load_validators()
    index = _read_strict_json(CORPUS / "index.json")
    allowed_rules = {"R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9"}
    for entry in index["invalid"]:
        relative = entry["path"]
        rule_code = entry["rule"]
        assert rule_code in allowed_rules, relative
        try:
            _evaluate_vector(CORPUS / relative, validators)
        except ValueError as exc:
            assert rule_code in str(exc), (relative, rule_code, exc)
        else:
            raise AssertionError(f"{relative} unexpectedly validated")


def test_k3_truth_table_and_cooldown_and_anti_toctou() -> None:
    # Full K3 truth table checks.
    assert _k3_not(TRUE) == FALSE
    assert _k3_not(FALSE) == TRUE
    assert _k3_not(UNKNOWN) == UNKNOWN
    assert _k3_and(FALSE, UNKNOWN) == FALSE
    assert _k3_and(TRUE, UNKNOWN) == UNKNOWN
    assert _k3_and(TRUE, TRUE) == TRUE
    assert _k3_or(TRUE, UNKNOWN) == TRUE
    assert _k3_or(FALSE, UNKNOWN) == UNKNOWN
    assert _k3_or(FALSE, FALSE) == FALSE

    validators = _load_validators()
    base = _read_strict_json(CORPUS / "valid" / "memory-pressure-downgrade-preset.json")

    # Cooldown suppresses re-triggering within declared cooldown_seconds (60s).
    within_cooldown = copy.deepcopy(base)
    within_cooldown["last_applied_at"] = {"mem-pressure-brainstorm": "2026-12-08T00:00:30Z"}
    within_cooldown["eval_at"] = "2026-12-08T00:01:00Z"
    suppressed = _evaluate_rule_eval_case(within_cooldown, validators, _source_index())
    assert "mem-pressure-brainstorm" in suppressed["suppressed_by_cooldown"]
    assert suppressed["switch_event"] is None
    assert suppressed["resolution"]["effective"]["preference"]["active_preset"] == "corrido"

    # Anti-TOCTOU: on_spawn revalidates against fresh facts snapshot (not cached tick).
    fresh_spawn = copy.deepcopy(base)
    fresh_spawn["evaluation_point"] = "on_spawn"
    fresh_spawn["facts_snapshot"]["facts"]["host.free_memory_pct"] = {
        "state": "unknown",
        "epistemic_origin": "observed",
        "source": "daemon:inactive",
    }
    fresh_outcome = _evaluate_rule_eval_case(fresh_spawn, validators, _source_index())
    assert fresh_outcome["k3_results"]["mem-pressure-brainstorm"] == UNKNOWN
    assert fresh_outcome["switch_event"] is None

    # Conflict fail-closed preserves previous state when verifying baseline separately.
    conflict_case = _read_strict_json(CORPUS / "invalid" / "conflicting-select-preset-same-priority.json")
    baseline = _resolve_bundle(conflict_case["bundle"], validators, _source_index())
    assert baseline["effective"]["preference"]["active_preset"] == "corrido"
    try:
        _evaluate_rule_eval_case(conflict_case, validators, _source_index())
    except ValueError as exc:
        assert "R6" in str(exc)
    else:
        raise AssertionError("conflicting same-priority select_preset unexpectedly succeeded")


def test_large_rule_eval_200kb_under_one_second() -> None:
    validators = _load_validators()
    path = CORPUS / "performance" / "large-rule-eval-200kb.json"
    raw = path.read_bytes()
    assert 190_000 <= len(raw) <= 230_000
    _evaluate_vector(path, validators)
    started = time.perf_counter()
    outcome = _evaluate_vector(path, validators)
    elapsed = time.perf_counter() - started
    assert outcome["resolution"]["schema"] == "seif.config-resolution.v1"
    assert elapsed < 1.0, f"~200 KB rule eval took {elapsed:.3f}s"


def test_corpus_manifest_and_index_hash() -> None:
    manifest = _strict_loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert manifest["entry_count"] == len(manifest["entries"])
    matches = [entry for entry in manifest["entries"] if entry["id"] == "070-config-rules"]
    assert len(matches) == 1
    entry = matches[0]
    assert entry["path"] == "corpus/070-config-rules/index.json"
    assert entry["layer"] == "SEIF-CONFIG-RULES-v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()
