"""Offline reference checks for the candidate SEIF-CONFIG-ASSETS-v1 corpus (069)."""

from __future__ import annotations

import copy
import hashlib
import json
import re
import time
from pathlib import Path
from typing import Any

import jsonschema
import rfc8785

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "069-config-assets"
SCHEMA_DIR = ROOT.parent / "seif-schema" / "experiments" / "config-assets"
HOST_REGISTRY_SCHEMA_PATH = ROOT.parent / "seif-schema" / "experiments" / "host-registry" / "host-registry.schema.json"
CONTEXT_POLICY_SCHEMA_PATH = ROOT.parent / "seif-schema" / "experiments" / "context-selection" / "context-policy.schema.json"
MANIFEST_PATH = ROOT / "corpus" / "protocol-conformance-manifest-v0.1.json"

MAX_ASSET_BYTES = 262_144
MAX_BUNDLE_BYTES = 1_048_576
MAX_EXT_SCHEMA_BYTES = 65_536
MAX_EXT_SCHEMA_DEPTH = 16
MAX_SAFE_INTEGER = 9_007_199_254_740_991

SECRET_KEY_RE = re.compile(
    r"(?:TOKEN|PASSWORD|SECRET|PRIVATE|API_KEY|DSN|DATABASE_URL|ACCESS_KEY|SIGNING_KEY)",
    re.I,
)
SECRET_VALUE_RE = re.compile(
    r"(?:sk-[A-Za-z0-9]{16,}|ghp_[A-Za-z0-9]{20,}|-----BEGIN [A-Z ]*PRIVATE KEY-----)"
)
ABS_UNIX_PATH_RE = re.compile(r"^/[A-Za-z0-9_.-]+")
ABS_WIN_PATH_RE = re.compile(r"^(?:[A-Za-z]:[\\/]|\\\\)")
EXT_KEY_RE = re.compile(r"^x-[a-z0-9][a-z0-9-]{0,31}-[a-z0-9][a-z0-9_.-]{0,63}$")

FORBIDDEN_EXT_SCHEMA_KEYWORDS = {
    "$dynamicRef",
    "$dynamicAnchor",
    "$recursiveRef",
    "$recursiveAnchor",
    "unevaluatedProperties",
    "unevaluatedItems",
}
NON_PORTABLE_REGEX_TOKENS = (
    "(?=",
    "(?!",
    "(?<=",
    "(?<!",
    "(?P<",
    "(?<",
    "(?>",
    "++",
    "*+",
    "?+",
    "}+",
    "\\d",
    "\\D",
    "\\w",
    "\\W",
    "\\s",
    "\\S",
    "\\k<",
)
BACKREF_RE = re.compile(r"\\[1-9]")

# Protocol-owned field catalog (D1). Instances cannot declare or alter classes.
PROTOCOL_FIELD_CATALOG: dict[str, tuple[str, str, str]] = {
    "host_hard_limits.max_agents": ("host_hard_limit", "narrow_min", "host_only"),
    "host_hard_limits.allowed_clients": ("host_hard_limit", "narrow_intersect", "host_only"),
    "host_hard_limits.allowed_models": ("host_hard_limit", "narrow_intersect", "host_only"),
    "authority.default_items": ("authority_capacity", "narrow_intersect", "product_to_child"),
    "authority.context_policy": ("authority_capacity", "per_field", "product_to_child"),
    "authority.context_policy.verbs": ("authority_capacity", "narrow_intersect", "product_to_child"),
    "authority.context_policy.verbs.*.expand": ("authority_capacity", "narrow_intersect", "product_to_child"),
    "authority.context_policy.verbs.*.budget": ("authority_capacity", "narrow_min", "product_to_child"),
    "authority.context_policy.verbs.*.max_age_seconds": ("authority_capacity", "narrow_min", "product_to_child"),
    "authority.context_policy.verbs.*.min_relevance": ("authority_capacity", "narrow_max", "product_to_child"),
    "authority.context_policy.verbs.*.layer_limits.*": ("authority_capacity", "narrow_min", "product_to_child"),
    "authority.context_policy.verbs.*.required_layers": ("authority_capacity", "narrow_union", "product_to_child"),
    "authority.max_agents_ceiling": ("authority_capacity", "narrow_min", "product_to_child"),
    "authority.perception.interval_seconds": ("authority_capacity", "narrow_max", "product_to_child"),
    "authority.perception.validity_seconds": ("authority_capacity", "narrow_min", "product_to_child"),
    "authority.guru_context_budget": ("authority_capacity", "narrow_min", "product_to_child"),
    "preference.active_preset": ("preference", "override_lww", "workspace_to_session"),
    "preference.presets": ("preference", "override_lww", "workspace_to_session"),
    "preference.roles": ("preference", "override_lww", "workspace_to_session"),
    "preference.guru": ("preference", "override_lww", "workspace_to_session"),
    "preference.extensions": ("preference", "override_lww", "workspace_to_session"),
}


def _strict_loads(raw: str) -> Any:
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

    def constant(token: str) -> Any:
        raise ValueError(f"R1 non-finite-number:{token}")

    return json.loads(raw, object_pairs_hook=pairs, parse_int=integer, parse_constant=constant)


def _jcs(value: Any) -> bytes:
    return rfc8785.dumps(value)


def _sha256_jcs(value: Any) -> str:
    return "sha256:" + hashlib.sha256(_jcs(value)).hexdigest()


def _read_strict_json(path: Path, max_bytes: int = MAX_BUNDLE_BYTES) -> Any:
    if path.stat().st_size > max_bytes:
        raise ValueError("R1 size-limit")
    raw = path.read_bytes()
    if len(raw) > max_bytes:
        raise ValueError("R1 size-limit")
    return _strict_loads(raw.decode("utf-8"))


def _check_no_secrets_or_paths(value: Any) -> None:
    if isinstance(value, dict):
        for key, child in value.items():
            if isinstance(child, str) and child and SECRET_KEY_RE.search(key):
                raise ValueError("R8 secret-literal")
            _check_no_secrets_or_paths(child)
    elif isinstance(value, list):
        for child in value:
            _check_no_secrets_or_paths(child)
    elif isinstance(value, str):
        if SECRET_VALUE_RE.search(value):
            raise ValueError("R8 secret-value")
        if ABS_UNIX_PATH_RE.match(value) or ABS_WIN_PATH_RE.match(value):
            raise ValueError("R8 absolute-host-path")


def _is_portable_re2_ecma262(pattern: str) -> bool:
    if any(token in pattern for token in NON_PORTABLE_REGEX_TOKENS):
        return False
    if BACKREF_RE.search(pattern):
        return False
    try:
        re.compile(pattern)
    except re.error:
        return False
    return True


def _schema_depth(node: Any) -> int:
    if isinstance(node, dict):
        return 1 + max((_schema_depth(v) for v in node.values()), default=0)
    if isinstance(node, list):
        return 1 + max((_schema_depth(v) for v in node), default=0)
    return 1


def _validate_extension_schema_profile(schema_doc: Any) -> None:
    if not isinstance(schema_doc, dict):
        raise ValueError("R6 extension-schema-not-object")
    if len(_jcs(schema_doc)) > MAX_EXT_SCHEMA_BYTES:
        raise ValueError("R1 extension-schema-size-limit")
    if schema_doc.get("$schema") != "https://json-schema.org/draft/2020-12/schema":
        raise ValueError("R6 extension-schema-dialect")
    if _schema_depth(schema_doc) > MAX_EXT_SCHEMA_DEPTH:
        raise ValueError("R6 extension-schema-depth")
    jsonschema.Draft202012Validator.check_schema(schema_doc)

    def walk(node: Any, visiting: tuple[str, ...] = ()) -> None:
        if isinstance(node, dict):
            for forbidden in FORBIDDEN_EXT_SCHEMA_KEYWORDS:
                if forbidden in node:
                    raise ValueError(f"R6 forbidden-keyword:{forbidden}")
            if "$ref" in node:
                ref = node["$ref"]
                if not isinstance(ref, str) or not ref.startswith("#/$defs/"):
                    raise ValueError("R6 external-ref-forbidden")
                def_name = ref.removeprefix("#/$defs/")
                defs = schema_doc.get("$defs", {})
                if def_name not in defs:
                    raise ValueError("R6 unresolved-local-ref")
                if def_name in visiting:
                    raise ValueError("R6 cyclic-local-ref")
                walk(defs[def_name], visiting + (def_name,))
            if node.get("type") == "object" or "properties" in node or "patternProperties" in node:
                if node.get("additionalProperties") is not False:
                    raise ValueError("R6 open-object-in-extension-schema")
            if "pattern" in node:
                pat = node["pattern"]
                if not isinstance(pat, str) or not _is_portable_re2_ecma262(pat):
                    raise ValueError("R6 nonportable-pattern")
            if "patternProperties" in node and isinstance(node["patternProperties"], dict):
                for pat, sub in node["patternProperties"].items():
                    if not _is_portable_re2_ecma262(pat):
                        raise ValueError("R6 nonportable-pattern")
                    walk(sub, visiting)
            for key, child in node.items():
                if key != "patternProperties":
                    walk(child, visiting)
        elif isinstance(node, list):
            for child in node:
                walk(child, visiting)

    walk(schema_doc)


def _narrow_context_policy(parent: dict[str, Any], child: dict[str, Any]) -> dict[str, Any]:
    parent_verbs = parent["verbs"]
    child_verbs = child["verbs"]
    if not set(child_verbs).issubset(parent_verbs):
        raise ValueError("R4 verb-widening")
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


def _load_validators() -> dict[str, jsonschema.Draft202012Validator]:
    def strict_validator(path: Path) -> jsonschema.Draft202012Validator:
        schema = json.loads(path.read_text(encoding="utf-8"))
        jsonschema.Draft202012Validator.check_schema(schema)
        checker = jsonschema.Draft202012Validator.TYPE_CHECKER.redefine(
            "integer", lambda _, val: type(val) is int and abs(val) <= MAX_SAFE_INTEGER
        )
        return jsonschema.validators.extend(jsonschema.Draft202012Validator, type_checker=checker)(schema)

    return {
        "bundle": strict_validator(SCHEMA_DIR / "config-bundle-v1.schema.json"),
        "resolution": strict_validator(SCHEMA_DIR / "config-resolution-v1.schema.json"),
        "switch": strict_validator(SCHEMA_DIR / "config-switch-event-v1.schema.json"),
        "registry": strict_validator(HOST_REGISTRY_SCHEMA_PATH),
        "policy": strict_validator(CONTEXT_POLICY_SCHEMA_PATH),
    }


def _resolve_from_store(
    ref: dict[str, Any],
    store: dict[str, Any],
    expected_kind: str,
) -> Any:
    if ref.get("kind") != expected_kind:
        raise ValueError("R2 kind-mismatch")
    match = None
    for entry in store.get("assets", []):
        if (
            entry.get("kind") == ref["kind"]
            and entry.get("id") == ref["id"]
            and entry.get("version") == ref["version"]
        ):
            match = entry
            break
    if match is None:
        raise ValueError("R2 unavailable-source")
    doc = match["value"]
    if len(_jcs(doc)) > MAX_ASSET_BYTES:
        raise ValueError("R1 size-limit")
    if _sha256_jcs(doc) != ref["digest"]:
        raise ValueError("R2 digest-mismatch")
    if "digest" in match and match["digest"] != ref["digest"]:
        raise ValueError("R2 digest-mismatch")
    prod_head: str | None = None
    revoked: set[str] = set()
    for ev in match.get("_amendments", []):
        ev_kind = ev.get("event")
        if ev_kind == "label_set" and ev.get("label") == "production":
            if ev.get("old_version_digest") != prod_head:
                raise ValueError("R2 invalid-label-history")
            prod_head = ev.get("new_version_digest")
        elif ev_kind == "revoke":
            revoked.add(ev["version_digest"])
    if prod_head != ref["digest"] or prod_head in revoked:
        raise ValueError("R2 missing-production-label")
    return doc


def _resolve_source(
    ref: dict[str, Any],
    source_index: dict[tuple[str, str, str], Path],
    expected_kind: str,
    store: dict[str, Any] | None = None,
) -> Any:
    if store is not None:
        return _resolve_from_store(ref, store, expected_kind)
    if ref.get("kind") != expected_kind:
        raise ValueError("R2 kind-mismatch")
    key = (ref["kind"], ref["id"], ref["version"])
    if key not in source_index:
        raise ValueError("R2 unavailable-source")
    doc = _read_strict_json(source_index[key], MAX_ASSET_BYTES)
    if _sha256_jcs(doc) != ref["digest"]:
        raise ValueError("R2 digest-mismatch")
    return doc


def _validate_extensions(
    ext_block: dict[str, Any],
    project_slug: str | None,
    source_index: dict[tuple[str, str, str], Path],
    store: dict[str, Any] | None = None,
) -> dict[str, Any]:
    schema_ref = ext_block["schema_ref"]
    ext_schema = _resolve_source(schema_ref, source_index, "extension-schema", store=store)
    _validate_extension_schema_profile(ext_schema)
    fields = ext_block["fields"]
    for key in fields:
        if not EXT_KEY_RE.fullmatch(key):
            raise ValueError("R6 invalid-extension-prefix")
        if key.startswith("x-seif-"):
            raise ValueError("R6 reserved-seif-prefix")
        if project_slug and not key.startswith(f"x-{project_slug}-"):
            raise ValueError("R6 mismatched-project-prefix")
    try:
        jsonschema.Draft202012Validator(ext_schema).validate(fields)
    except jsonschema.ValidationError as exc:
        raise ValueError("R6 extension-instance-invalid") from exc
    return copy.deepcopy(fields)


def _resolve_bundle(
    case: dict[str, Any],
    validators: dict[str, jsonschema.Draft202012Validator],
    source_index: dict[tuple[str, str, str], Path],
) -> tuple[dict[str, Any], list[str]]:
    store = case.get("store")
    bundle = case["bundle"]
    if len(_jcs(bundle)) > MAX_BUNDLE_BYTES:
        raise ValueError("R1 bundle-size-limit")
    _check_no_secrets_or_paths(bundle)
    if list(validators["bundle"].iter_errors(bundle)):
        # Distinguish host_hard_limits placement error vs unknown field vs general schema failure.
        for idx, layer in enumerate(bundle.get("layers", [])):
            if isinstance(layer, dict) and idx != 1 and "host_hard_limits" in layer:
                raise ValueError("R3 host-hard-limits-below-host")
        raise ValueError("R3/R6 bundle-schema-invalid")

    for field_path in case.get("extra_fields", []):
        if field_path not in PROTOCOL_FIELD_CATALOG:
            raise ValueError(f"R4 unclassified-field:{field_path}")

    layers = bundle["layers"]
    if [layer["level"] for layer in layers] != ["product", "host", "workspace", "session", "child"]:
        raise ValueError("R3 invalid-layer-order")

    host_layer = layers[1]
    # Absent host_hard_limits means no host ceiling (recorded as undeclared). A present value
    # was already shape-checked by the bundle schema above, so malformed input failed closed.
    host_limits = host_layer.get("host_hard_limits")
    host_declared = host_limits is not None
    host_max = host_limits["max_agents"] if host_declared else None

    if "registry" in case:
        reg = case["registry"]
        if list(validators["registry"].iter_errors(reg)):
            raise ValueError("R3 invalid-host-registry")
        if reg.get("host_hard_limits") != host_limits:
            raise ValueError("R3 host-registry-limits-mismatch")

    project_slug = bundle.get("project", {}).get("slug")
    allowed_clients = set(host_limits.get("allowed_clients", [])) if host_declared and "allowed_clients" in host_limits else None
    allowed_models = set(host_limits.get("allowed_models", [])) if host_declared and "allowed_models" in host_limits else None

    effective_policy: dict[str, Any] | None = None
    effective_items: list[dict[str, Any]] | None = None
    # None means no ceiling: undeclared host limits contribute no term to min(...).
    authority_cap_max_agents: int | None = host_max
    perception_interval: int | None = None
    perception_validity: int | None = None
    guru_context_budget: int | str | None = None
    authority_omitted_layers: list[str] = []

    merged_presets: dict[str, dict[str, Any]] = {}
    active_preset_id: str | None = None
    role_overrides: dict[str, dict[str, Any]] = {}
    guru_overrides: dict[str, Any] = {}
    merged_extensions: dict[str, Any] = {}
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

    for idx, layer in enumerate(layers):
        level = layer["level"]
        if "authority" not in layer:
            if idx > 1:
                authority_omitted_layers.append(level)
        else:
            auth = layer["authority"]
            prev_policy = effective_policy
            prev_items = effective_items
            prev_cap = authority_cap_max_agents
            prev_interval = perception_interval
            prev_validity = perception_validity

            if "default_items" in auth:
                items = auth["default_items"]
                if effective_items is None:
                    effective_items = copy.deepcopy(items)
                else:
                    if any(item not in effective_items for item in items):
                        raise ValueError("R4 default-items-widening")
                    effective_items = [item for item in effective_items if item in items]
                provenance["authority.default_items"] = {
                    "value": effective_items,
                    "class": "authority_capacity",
                    "winning_layer": level,
                    "source_ref": f"layer:{level}#authority.default_items",
                    "rule_applied": "narrow_intersect",
                }

            if "context_policy" in auth:
                pol_ref = auth["context_policy"]
                pol_doc = _resolve_source(pol_ref, source_index, "context-policy", store=store)
                if list(validators["policy"].iter_errors(pol_doc)):
                    raise ValueError("R5 malformed-context-policy")
                if effective_policy is None:
                    effective_policy = {"verbs": pol_doc["verbs"]}
                else:
                    effective_policy = _narrow_context_policy(effective_policy, pol_doc)
                provenance["authority.context_policy"] = {
                    "value": pol_ref["id"],
                    "class": "authority_capacity",
                    "winning_layer": level,
                    "source_ref": f"context-policy:{pol_ref['id']}@{pol_ref['version']}",
                    "rule_applied": "narrow_intersect",
                }

            if "max_agents_ceiling" in auth:
                ceil = auth["max_agents_ceiling"]
                if idx > 1 and host_max is not None and ceil > host_max:
                    raise ValueError("R4 workspace-widens-host-ceiling")
                if idx > 1 and authority_cap_max_agents is not None and ceil > authority_cap_max_agents:
                    raise ValueError("R4 authority-ceiling-widening")
                authority_cap_max_agents = (
                    ceil if authority_cap_max_agents is None else min(authority_cap_max_agents, ceil)
                )
                provenance["authority.max_agents_ceiling"] = {
                    "value": authority_cap_max_agents,
                    "class": "authority_capacity",
                    "winning_layer": level,
                    "source_ref": f"layer:{level}#authority.max_agents_ceiling",
                    "rule_applied": "narrow_min",
                }

            if "perception" in auth:
                perc = auth["perception"]
                if "interval_seconds" in perc:
                    val = perc["interval_seconds"]
                    if perception_interval is not None and idx > 1 and val < perception_interval:
                        raise ValueError("R4 perception-interval-widening")
                    perception_interval = val if perception_interval is None else max(perception_interval, val)
                if "validity_seconds" in perc:
                    val = perc["validity_seconds"]
                    if perception_validity is not None and idx > 1 and val > perception_validity:
                        raise ValueError("R4 perception-validity-widening")
                    perception_validity = val if perception_validity is None else min(perception_validity, val)

            if "guru_context_budget" in auth:
                budget = auth["guru_context_budget"]
                if budget == "unbounded" and level != "host":
                    raise ValueError("R4 unbounded-budget-below-host")
                guru_context_budget = budget

            # R4 strict narrowing check when a layer below host explicitly enters the authority chain.
            if idx > 1:
                narrowed = (
                    (effective_items is not None and prev_items is not None and len(effective_items) < len(prev_items))
                    or (effective_policy is not None and prev_policy is not None and effective_policy != prev_policy)
                    or (
                        authority_cap_max_agents is not None
                        and (prev_cap is None or authority_cap_max_agents < prev_cap)
                    )
                    or (perception_interval is not None and prev_interval is not None and perception_interval > prev_interval)
                    or (perception_validity is not None and prev_validity is not None and perception_validity < prev_validity)
                )
                if not narrowed:
                    raise ValueError("R4 non-strict-authority-layer")

        if "preference" in layer:
            pref = layer["preference"]
            if "presets" in pref:
                for preset in pref["presets"]:
                    p_copy = copy.deepcopy(preset)
                    if "extensions" in p_copy:
                        p_copy["_validated_extensions"] = _validate_extensions(
                            p_copy["extensions"], project_slug, source_index, store=store
                        )
                    merged_presets[p_copy["id"]] = p_copy
            if "active_preset" in pref:
                active_preset_id = pref["active_preset"]
                provenance["preference.active_preset"] = {
                    "value": active_preset_id,
                    "class": "preference",
                    "winning_layer": level,
                    "source_ref": f"layer:{level}#preference.active_preset",
                    "rule_applied": "override_lww",
                }
            if "roles" in pref:
                for r_name, r_val in pref["roles"].items():
                    if allowed_clients is not None and "client" in r_val and r_val["client"] not in allowed_clients:
                        raise ValueError("R4/R5 client-not-in-host-allowlist")
                    if allowed_models is not None and "model" in r_val and r_val["model"] not in allowed_models:
                        raise ValueError("R4/R5 model-not-in-host-allowlist")
                    existing = role_overrides.setdefault(r_name, {})
                    existing.update(r_val)
                    provenance[f"preference.roles.{r_name}"] = {
                        "value": copy.deepcopy(existing),
                        "class": "preference",
                        "winning_layer": level,
                        "source_ref": f"layer:{level}#preference.roles.{r_name}",
                        "rule_applied": "override_lww",
                    }
            if "guru" in pref:
                g_val = pref["guru"]
                if allowed_clients is not None and "client" in g_val and g_val["client"] not in allowed_clients:
                    raise ValueError("R4/R5 client-not-in-host-allowlist")
                if allowed_models is not None and "model" in g_val and g_val["model"] not in allowed_models:
                    raise ValueError("R4/R5 model-not-in-host-allowlist")
                guru_overrides.update(g_val)
            if "extensions" in pref:
                ext_fields = _validate_extensions(pref["extensions"], project_slug, source_index, store=store)
                merged_extensions.update(ext_fields)
                provenance["preference.extensions"] = {
                    "value": copy.deepcopy(merged_extensions),
                    "class": "preference",
                    "winning_layer": level,
                    "source_ref": f"extension-schema:{pref['extensions']['schema_ref']['id']}",
                    "rule_applied": "override_lww",
                }

    if effective_policy is None:
        raise ValueError("R5 missing-base-context-policy")

    if active_preset_id is None or active_preset_id not in merged_presets:
        raise ValueError("R4 missing-active-preset")

    active_preset = merged_presets[active_preset_id]
    # Validate active preset roles and guru against host allowlists.
    effective_roles: dict[str, dict[str, Any]] = copy.deepcopy(active_preset["roles"])
    for r_name, r_override in role_overrides.items():
        effective_roles.setdefault(r_name, {}).update(r_override)
    for r_name, r_cfg in effective_roles.items():
        if allowed_clients is not None and "client" in r_cfg and r_cfg["client"] not in allowed_clients:
            raise ValueError("R4/R5 client-not-in-host-allowlist")
        if allowed_models is not None and "model" in r_cfg and r_cfg["model"] not in allowed_models:
            raise ValueError("R4/R5 model-not-in-host-allowlist")

    effective_guru = copy.deepcopy(active_preset.get("guru", {}))
    effective_guru.update(guru_overrides)
    if allowed_clients is not None and "client" in effective_guru and effective_guru["client"] not in allowed_clients:
        raise ValueError("R4/R5 client-not-in-host-allowlist")
    if allowed_models is not None and "model" in effective_guru and effective_guru["model"] not in allowed_models:
        raise ValueError("R4/R5 model-not-in-host-allowlist")

    preset_max_agents = active_preset["max_agents"]
    eval_mode = case.get("evaluation_mode", "declare")
    if eval_mode == "declare" and (
        (host_max is not None and preset_max_agents > host_max)
        or (authority_cap_max_agents is not None and preset_max_agents > authority_cap_max_agents)
    ):
        raise ValueError("R4 preset-exceeds-host-limit")

    effective_max_agents = min(
        term for term in (host_max, authority_cap_max_agents, preset_max_agents) if term is not None
    )
    clamped = effective_max_agents < preset_max_agents
    clamped_fields = ["max_agents"] if clamped else []
    provenance["effective.max_agents"] = {
        "value": effective_max_agents,
        "class": "authority_capacity",
        "winning_layer": "host" if clamped else "workspace",
        "source_ref": "SEIF-REGISTRY-v1#/host_hard_limits/max_agents" if clamped else f"preset:{active_preset_id}",
        "rule_applied": "host_clamp" if clamped else "narrow_min",
    }

    authority_state = {
        "context_policy": effective_policy,
        "default_items": effective_items or [],
        "max_agents_ceiling": authority_cap_max_agents,
        "effective_max_agents": effective_max_agents,
        "perception": {
            "interval_seconds": perception_interval,
            "validity_seconds": perception_validity,
        },
        "guru_context_budget": guru_context_budget,
    }
    preference_state = {
        "active_preset": active_preset_id,
        "roles": effective_roles,
        "guru": effective_guru,
        "extensions": merged_extensions,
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
    resolution = {
        "schema": "seif.config-resolution.v1",
        "authority_digest": _sha256_jcs(authority_state),
        "effective_digest": _sha256_jcs(effective_state),
        "clamped": clamped,
        "clamped_fields": clamped_fields,
        "effective": effective_state,
        "provenance": provenance,
    }
    validators["resolution"].validate(resolution)
    return resolution, authority_omitted_layers


def _wider_min(before: Any, after: Any) -> bool:
    b = float("inf") if before is None or before == "unbounded" else float(before)
    a = float("inf") if after is None or after == "unbounded" else float(after)
    return a > b


def _wider_max(before: Any, after: Any) -> bool:
    b = float("-inf") if before is None else float(before)
    a = float("-inf") if after is None else float(after)
    return a < b


def _wider_intersect(before: Any, after: Any) -> bool:
    if before is None:
        return False
    if after is None:
        return True
    have = {_jcs(item) for item in before}
    return any(_jcs(item) not in have for item in after)


def _policy_widens(before: dict[str, Any] | None, after: dict[str, Any] | None) -> bool:
    b_verbs = (before or {}).get("verbs", {})
    a_verbs = (after or {}).get("verbs", {})
    for verb, a_rule in a_verbs.items():
        if verb not in b_verbs:
            return True
        b_rule = b_verbs[verb]
        if not b_rule.get("expand", False) and a_rule.get("expand", False):
            return True
        if _wider_min(b_rule.get("budget"), a_rule.get("budget")):
            return True
        if _wider_min(b_rule.get("max_age_seconds"), a_rule.get("max_age_seconds")):
            return True
        if _wider_max(b_rule.get("min_relevance"), a_rule.get("min_relevance")):
            return True
        b_limits = b_rule.get("layer_limits", {})
        a_limits = a_rule.get("layer_limits", {})
        for layer_name in set(b_limits) | set(a_limits):
            if _wider_min(b_limits.get(layer_name), a_limits.get(layer_name)):
                return True
        # required_layers merges by narrow_union: removing a required layer widens.
        a_req = set(a_rule.get("required_layers", []))
        b_req = set(b_rule.get("required_layers", []))
        if not b_req.issubset(a_req):
            return True
    return False


def _authority_widenings(before_res: dict[str, Any], after_res: dict[str, Any]) -> list[str]:
    b_eff = before_res["effective"]
    a_eff = after_res["effective"]
    b_host = b_eff.get("host_hard_limits") or {}
    a_host = a_eff.get("host_hard_limits") or {}
    b_auth = b_eff.get("authority") or {}
    a_auth = a_eff.get("authority") or {}
    b_perc = b_auth.get("perception") or {}
    a_perc = a_auth.get("perception") or {}
    widenings: list[str] = []
    if _wider_min(b_eff.get("max_agents"), a_eff.get("max_agents")):
        widenings.append("effective.max_agents")
    if _wider_min(b_host.get("max_agents"), a_host.get("max_agents")):
        widenings.append("host_hard_limits.max_agents")
    if _wider_intersect(b_host.get("allowed_clients"), a_host.get("allowed_clients")):
        widenings.append("host_hard_limits.allowed_clients")
    if _wider_intersect(b_host.get("allowed_models"), a_host.get("allowed_models")):
        widenings.append("host_hard_limits.allowed_models")
    if _wider_intersect(b_auth.get("default_items") or [], a_auth.get("default_items") or []):
        widenings.append("authority.default_items")
    if _policy_widens(b_auth.get("context_policy"), a_auth.get("context_policy")):
        widenings.append("authority.context_policy")
    if _wider_min(b_auth.get("max_agents_ceiling"), a_auth.get("max_agents_ceiling")):
        widenings.append("authority.max_agents_ceiling")
    if _wider_max(b_perc.get("interval_seconds"), a_perc.get("interval_seconds")):
        widenings.append("authority.perception.interval_seconds")
    if _wider_min(b_perc.get("validity_seconds"), a_perc.get("validity_seconds")):
        widenings.append("authority.perception.validity_seconds")
    if _wider_min(b_auth.get("guru_context_budget"), a_auth.get("guru_context_budget")):
        widenings.append("authority.guru_context_budget")
    return widenings


def _validate_switch(
    before_res: dict[str, Any],
    after_res: dict[str, Any],
    event: dict[str, Any],
    validators: dict[str, jsonschema.Draft202012Validator],
) -> None:
    if list(validators["switch"].iter_errors(event)):
        raise ValueError("R10 invalid-switch-event-shape")
    if event["before_authority_digest"] != before_res["authority_digest"]:
        raise ValueError("R10 before-authority-digest-mismatch")
    if event["after_authority_digest"] != after_res["authority_digest"]:
        raise ValueError("R10 after-authority-digest-mismatch")
    if event["before_effective_digest"] != before_res["effective_digest"]:
        raise ValueError("R10 before-effective-digest-mismatch")
    if event["after_effective_digest"] != after_res["effective_digest"]:
        raise ValueError("R10 after-effective-digest-mismatch")
    if event["before_max_agents"] != before_res["effective"]["max_agents"]:
        raise ValueError("R10 before-max-agents-mismatch")
    if event["after_max_agents"] != after_res["effective"]["max_agents"]:
        raise ValueError("R10 after-max-agents-mismatch")
    if _authority_widenings(before_res, after_res):
        consent_ref = event.get("consent_ref", "")
        if not isinstance(consent_ref, str) or not consent_ref:
            raise ValueError("R10 widening-requires-consent-13")


def _source_index() -> dict[tuple[str, str, str], Path]:
    return {
        ("context-policy", "product/default-policy", "1.0.0"): CORPUS / "sources" / "context-policy-product.json",
        ("context-policy", "product/single-required-policy", "1.0.0"): CORPUS / "sources" / "context-policy-product-single-required.json",
        ("context-policy", "workspace/default-policy", "1.0.0"): CORPUS / "sources" / "context-policy-workspace.json",
        ("extension-schema", "plain-b/formation-ext", "1.0.0"): CORPUS / "sources" / "extension-schema-plain-b.json",
        ("extension-schema", "plain-b/nonportable-ext", "1.0.0"): CORPUS / "sources" / "extension-schema-nonportable.json",
    }


def _evaluate_vector(path: Path, validators: dict[str, jsonschema.Draft202012Validator]) -> Any:
    case = _read_strict_json(path, MAX_BUNDLE_BYTES)
    sources = _source_index()
    kind = case["kind"]
    if kind == "bundle":
        return _resolve_bundle(case, validators, sources)
    if kind == "switch":
        before_res, _ = _resolve_bundle(
            {
                "bundle": case["before_bundle"],
                "evaluation_mode": case.get("before_mode", "declare"),
                **({"store": case["store"]} if "store" in case else {}),
            },
            validators,
            sources,
        )
        after_res, _ = _resolve_bundle(
            {
                "bundle": case["after_bundle"],
                "evaluation_mode": case.get("after_mode", "declare"),
                **({"store": case["store"]} if "store" in case else {}),
            },
            validators,
            sources,
        )
        _validate_switch(before_res, after_res, case["switch_event"], validators)
        return before_res, after_res
    raise AssertionError(f"unknown vector kind: {kind}")


def test_valid_config_assets_vectors() -> None:
    validators = _load_validators()
    index = _read_strict_json(CORPUS / "index.json")
    assert index["id"] == "069-config-assets"
    assert index["status"] == "candidate"
    for relative in index["valid"]:
        result = _evaluate_vector(CORPUS / relative, validators)
        if relative == "valid/layered-presets.json":
            res, _ = result
            assert res["effective"]["max_agents"] == 4
            assert res["authority_digest"] != res["effective_digest"]
            assert res["clamped"] is False
        elif relative == "valid/project-extension-schema.json":
            res, _ = result
            assert res["effective"]["preference"]["extensions"]["x-plain-b-mode"] == "quiet"
        elif relative == "valid/host-clamp-event.json":
            before_res, after_res = result
            assert before_res["effective"]["max_agents"] == 7
            assert after_res["effective"]["max_agents"] == 5
            assert after_res["clamped"] is True
            assert after_res["clamped_fields"] == ["max_agents"]
        elif relative == "valid/switch-widens-with-consent.json":
            before_res, after_res = result
            assert before_res["effective"]["max_agents"] == 4
            assert after_res["effective"]["max_agents"] == 7
        elif relative == "valid/host-limits-undeclared.json":
            res, _ = result
            # No host term: host_hard_limits is recorded as undeclared, not as a value.
            assert "host_hard_limits" not in res["effective"]
            assert "host_hard_limits.max_agents" not in res["provenance"]
            assert res["provenance"]["host_hard_limits"]["state"] == "undeclared"
            assert "value" not in res["provenance"]["host_hard_limits"]
            assert res["effective"]["max_agents"] == 7
            assert res["clamped"] is False
        elif relative == "valid/preference-only-layer.json":
            res, omitted = result
            assert "session" in omitted
            assert "child" in omitted
            case = _read_strict_json(CORPUS / relative)
            base_bundle = copy.deepcopy(case["bundle"])
            base_bundle["layers"][3] = {"level": "session"}
            base_res, _ = _resolve_bundle({"bundle": base_bundle}, validators, _source_index())
            assert res["authority_digest"] == base_res["authority_digest"]
            assert res["effective_digest"] != base_res["effective_digest"]
        elif relative == "valid/store-pinned-asset.json":
            res, _ = result
            assert res["effective"]["max_agents"] == 4
            assert res["provenance"]["authority.context_policy"]["value"] == "workspace/default-policy"
        elif relative == "valid/switch-adds-allowlist-no-consent.json":
            before_res, after_res = result
            assert "allowed_models" not in before_res["effective"]["host_hard_limits"]
            assert "allowed_models" in after_res["effective"]["host_hard_limits"]
            assert _authority_widenings(before_res, after_res) == []


def test_invalid_config_assets_vectors() -> None:
    validators = _load_validators()
    index = _read_strict_json(CORPUS / "index.json")
    allowed_rules = {"R1", "R2", "R3", "R4", "R5", "R6", "R7", "R8", "R9", "R10", "R11"}
    for entry in index["invalid"]:
        relative = entry["path"]
        rule = entry["rule"]
        assert rule in allowed_rules, relative
        path = CORPUS / relative
        try:
            _evaluate_vector(path, validators)
        except ValueError as exc:
            assert rule in str(exc), (relative, rule, exc)
        else:
            raise AssertionError(f"{relative} unexpectedly validated")


def test_extension_profile_rejects_x_seif_and_nonportable_patterns() -> None:
    validators = _load_validators()
    base = _read_strict_json(CORPUS / "valid" / "project-extension-schema.json")
    x_seif = copy.deepcopy(base)
    x_seif["bundle"]["layers"][2]["preference"]["presets"][0]["extensions"]["fields"] = {
        "x-seif-bypass": "quiet"
    }
    try:
        _resolve_bundle(x_seif, validators, _source_index())
    except ValueError as exc:
        assert "R6" in str(exc)
    else:
        raise AssertionError("x-seif- prefix accepted")


def test_large_config_bundle_200kb_validates_under_one_second() -> None:
    validators = _load_validators()
    path = CORPUS / "performance" / "large-bundle-200kb.json"
    raw = path.read_bytes()
    assert 190_000 <= len(raw) <= 230_000
    # Warm schema compilation and JCS once, then measure parse + schema + semantic validation.
    _evaluate_vector(path, validators)
    started = time.perf_counter()
    res, _ = _evaluate_vector(path, validators)
    elapsed = time.perf_counter() - started
    assert res["schema"] == "seif.config-resolution.v1"
    assert elapsed < 1.0, f"~200 KB config bundle took {elapsed:.3f}s"


def test_corpus_manifest_and_index_hash() -> None:
    manifest = _strict_loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    assert manifest["entry_count"] == len(manifest["entries"])
    matches = [entry for entry in manifest["entries"] if entry["id"] == "069-config-assets"]
    assert len(matches) == 1
    entry = matches[0]
    assert entry["path"] == "corpus/069-config-assets/index.json"
    assert entry["layer"] == "SEIF-CONFIG-ASSETS-v1/candidate"
    assert entry["in_first_baseline"] is False
    assert entry["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()


def test_store_requires_active_production_label() -> None:
    validators = _load_validators()
    case = _read_strict_json(CORPUS / "valid" / "store-pinned-asset.json")
    # Removing label_set leaves the version without an active production label.
    no_prod = copy.deepcopy(case)
    no_prod["store"]["assets"][0]["_amendments"] = no_prod["store"]["assets"][0]["_amendments"][:1]
    try:
        _resolve_bundle(no_prod, validators, _source_index())
    except ValueError as exc:
        assert "R2" in str(exc)
    else:
        raise AssertionError("store asset without production label accepted")


def test_r10_absent_values_and_required_layers_with_consent_and_narrowing() -> None:
    validators = _load_validators()
    sources = _source_index()

    # Removing allowed_models widens, so it succeeds when consent_ref is provided.
    rem_models = _read_strict_json(CORPUS / "invalid" / "switch-removes-allowed-models-without-consent.json")
    rem_models["switch_event"]["consent_ref"] = "consent-13-models-001"
    b_res, _ = _resolve_bundle({"bundle": rem_models["before_bundle"]}, validators, sources)
    a_res, _ = _resolve_bundle({"bundle": rem_models["after_bundle"]}, validators, sources)
    assert "host_hard_limits.allowed_models" in _authority_widenings(b_res, a_res)
    _validate_switch(b_res, a_res, rem_models["switch_event"], validators)

    # Removing a required_layer widens (succeeds with consent); adding one narrows (no consent needed).
    rem_req = _read_strict_json(CORPUS / "invalid" / "switch-removes-required-layer-without-consent.json")
    b_req, _ = _resolve_bundle({"bundle": rem_req["before_bundle"]}, validators, sources)
    a_req, _ = _resolve_bundle({"bundle": rem_req["after_bundle"]}, validators, sources)
    assert "authority.context_policy" in _authority_widenings(b_req, a_req)
    assert _authority_widenings(a_req, b_req) == []
    rem_req["switch_event"]["consent_ref"] = "consent-13-req-layer-001"
    _validate_switch(b_req, a_req, rem_req["switch_event"], validators)

    # Removing max_agents_ceiling widens (R10 without consent); adding one narrows (valid without consent).
    base = _read_strict_json(CORPUS / "valid" / "layered-presets.json")["bundle"]
    without_ceil = copy.deepcopy(base)
    del without_ceil["layers"][0]["authority"]["max_agents_ceiling"]
    del without_ceil["layers"][1]["authority"]["max_agents_ceiling"]
    del without_ceil["layers"][1]["host_hard_limits"]
    with_ceil = copy.deepcopy(without_ceil)
    with_ceil["layers"][0]["authority"]["max_agents_ceiling"] = 7
    res_no_ceil, _ = _resolve_bundle({"bundle": without_ceil}, validators, sources)
    res_with_ceil, _ = _resolve_bundle({"bundle": with_ceil}, validators, sources)
    assert _authority_widenings(res_no_ceil, res_with_ceil) == []
    assert "authority.max_agents_ceiling" in _authority_widenings(res_with_ceil, res_no_ceil)
