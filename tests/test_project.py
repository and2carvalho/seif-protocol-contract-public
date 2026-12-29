"""Offline semantic and compatibility checks for the SEIF-PROJECT-v1 corpus."""

from __future__ import annotations

import hashlib
import copy
import json
import posixpath
import re
import time
from pathlib import Path, PurePosixPath
from typing import Any

import jsonschema
import rfc8785

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "corpus" / "067-project"
SELECTED_WORKSPACE_PATH = CORPUS / "fixtures" / "selected-workspace" / "workspace.seif.json"
SELECTED_WORKSPACE_ROOT = "/selected/inner-outter-context"
SIBLING_WORKSPACE_PATH = CORPUS / "fixtures" / "selected-workspace" / "sibling-workspace.seif.json"
SIBLING_WORKSPACE_ROOT = "/selected/editor-manager"
SCHEMA_PATH = ROOT.parent / "seif-schema" / "experiments" / "project" / "SEIF-PROJECT-v1.schema.json"
MANIFEST_PATH = ROOT / "corpus" / "protocol-conformance-manifest-v0.1.json"
MAX_SAFE_INTEGER = 9007199254740991
MAX_DOCUMENT_BYTES = 1_048_576
SECRET_NAME = re.compile(r"(?:TOKEN|PASSWORD|SECRET|PRIVATE|API_KEY|DSN|DATABASE_URL|ACCESS_KEY|SIGNING_KEY)", re.I)


def _strict_loads(raw: str) -> Any:
    def pairs(items: list[tuple[str, Any]]) -> dict[str, Any]:
        result: dict[str, Any] = {}
        for key, value in items:
            if key in result:
                raise ValueError("duplicate_key")
            result[key] = value
        return result

    def integer(token: str) -> int:
        value = int(token)
        if abs(value) > MAX_SAFE_INTEGER:
            raise ValueError("integer_range")
        return value

    def constant(_: str) -> Any:
        raise ValueError("non_json_number")

    return json.loads(raw, object_pairs_hook=pairs, parse_int=integer, parse_constant=constant)


def _schema_validator() -> jsonschema.Draft202012Validator:
    return jsonschema.Draft202012Validator(json.loads(SCHEMA_PATH.read_text(encoding="utf-8")))


def _selected_workspace(path: Path = SELECTED_WORKSPACE_PATH) -> Any:
    return _strict_loads(path.read_text(encoding="utf-8"))


def _selected_workspace_roots(marker: dict[str, Any]) -> dict[str, str] | None:
    """Return key-to-relative-root declarations from a selected v2 workspace marker."""
    container = marker.get("container", {})
    root_name = container.get("name")
    members = marker.get("members")
    if marker.get("protocol") != "SEIF-WORKSPACE-v2" or not isinstance(root_name, str):
        return None
    if not isinstance(members, list):
        return None
    roots = {root_name: "."}
    for member in members:
        if not isinstance(member, dict):
            return None
        name = member.get("name")
        path = member.get("path")
        if not isinstance(name, str) or not isinstance(path, str):
            return None
        if PurePosixPath(path).is_absolute() or re.match(r"^[A-Za-z]:[\\/]", path):
            return None
        normalized = posixpath.normpath(path)
        if name in roots and roots[name] != normalized:
            return None
        roots[name] = normalized
    return roots


def _resolved_source_path(
    source: dict[str, Any],
    roots: dict[str, str],
    selected_root: str = SELECTED_WORKSPACE_ROOT,
) -> str | None:
    """Resolve a portable source key and relative path against the selected marker."""
    member_relative = roots.get(source["workspace"])
    if member_relative is None:
        return None
    member_root = posixpath.normpath(posixpath.join(selected_root, member_relative))
    resolved = posixpath.normpath(posixpath.join(member_root, source["path"]))
    return resolved if posixpath.commonpath((member_root, resolved)) == member_root else None


def _valid(document: Any, validator: jsonschema.Draft202012Validator) -> bool:
    if not isinstance(document, dict):
        return False
    if len(rfc8785.dumps(document)) > MAX_DOCUMENT_BYTES:
        return False
    if list(validator.iter_errors(document)):
        return False
    workspaces = document["workspaces"]
    keys = [workspace["key"] for workspace in workspaces]
    if len(keys) != len(set(keys)):
        return False
    identities = [workspace["identity"].get("workspace_id") for workspace in workspaces]
    identities = [identity for identity in identities if identity is not None]
    if len(identities) != len(set(identities)):
        return False
    known_ids = set(identities)
    relations = set()
    for relation in document.get("relations", []):
        if (relation["source_workspace_id"] not in known_ids
                or relation["target_workspace_id"] not in known_ids):
            return False
        edge = (relation["source_workspace_id"], relation["target_workspace_id"], relation["relation"])
        if edge in relations:
            return False
        relations.add(edge)
    runtime = document["runtime"]
    services = runtime["services"]
    names = [service["name"] for service in services]
    if len(names) != len(set(names)):
        return False
    network = runtime["network"]
    if network["mode"] == "trusted-tailnet" and not network.get("trust_basis"):
        return False
    credentials = {(item["name"], item["scope"]) for item in runtime["credentials"]}
    for service in services:
        build = service.get("build", {})
        if build.get("source_commit"):
            pin = service["image"]["pin"]
            if pin["kind"] != "commit" or pin["value"] != build["source_commit"]:
                return False
        for build_input in build.get("inputs", []):
            if not build_input.get("source_commit"):
                return False
        if any(SECRET_NAME.search(item["name"]) and item["kind"] == "literal" for item in service["environment"]):
            return False
        if any((name, "build") not in credentials for name in service["build_uses"]):
            return False
        if any(port["exposure"] == "host" and port.get("bind") not in {"127.0.0.1", "::1"}
               for port in service["ports"]):
            if runtime["network"]["mode"] != "trusted-tailnet" or not runtime["network"].get("trust_basis"):
                return False
    registry = runtime.get("registry", {})
    registry_credential = registry.get("credential")
    if registry_credential and not any(name == registry_credential and scope.startswith("registry-")
                                       for name, scope in credentials):
        return False
    if document["profile"] == "default":
        if any(service["placement"] != "container"
               or not service.get("command")
               or not service["command"][0].strip()
               for service in services):
            return False
        required_components = {"cli", "daemon", "workstation", "studio", "langchain-seif-api"}
        declared_components = {component for service in services for component in service["components"]}
        if not required_components <= declared_components:
            return False
        images = {(service["image"]["reference"], service["image"]["pin"]["kind"],
                   service["image"]["pin"]["value"]) for service in services}
        if len(images) != 1:
            return False
        if runtime.get("storage", {}).get("host_daemon") is True:
            return False
        if any(volume["source"]["kind"] != "volume"
               for service in services for volume in service["volumes"]):
            return False
    elif document["profile"] == "full":
        by_component = {component: [] for component in ("database", "object-storage", "engine", "log", "ingress", "langchain-seif-api", "studio", "workstation")}
        for service in services:
            for component in service["components"]:
                if component in by_component:
                    by_component[component].append(service)
        if any(not matches for matches in by_component.values()):
            return False
        if len(by_component["database"]) != 1 or len(by_component["object-storage"]) != 1:
            return False
        if by_component["workstation"][0]["placement"] != "host":
            return False
        if (by_component["database"][0]["name"] != "postgres"
                or by_component["object-storage"][0]["name"] != "minio"
                or by_component["engine"][0]["name"] != "seif-engine"
                or by_component["log"][0]["name"] != "seif-log"
                or by_component["ingress"][0]["name"] != "ingress"):
            return False
    elif document["profile"] == "simulation":
        workspace_keys = set(keys)
        selected_roots = _selected_workspace_roots(_selected_workspace())
        if selected_roots is None:
            return False
        mappings = runtime["workspace_mappings"]
        mapped_workspaces = [mapping["workspace"] for mapping in mappings]
        if len(mapped_workspaces) != len(set(mapped_workspaces)):
            return False
        if any(mapping["workspace"] not in workspace_keys
               or _resolved_source_path(mapping["source"], selected_roots) is None
               for mapping in mappings):
            return False

        ingress = runtime.get("ingress", [])
        ingress_services = [item["service"] for item in ingress]
        if len(ingress_services) != len(set(ingress_services)):
            return False
        services_by_name = {service["name"]: service for service in services}
        for route in ingress:
            service = services_by_name.get(route["service"])
            if service is None or service["placement"] != "container":
                return False
            if not any(port["container"] == route["listener_port"]
                       for port in service["ports"]):
                return False

        observations = runtime.get("observations", {})
        workspace_observations = observations.get("workspace_mappings", [])
        observed_workspaces = [item["workspace"] for item in workspace_observations]
        if len(observed_workspaces) != len(set(observed_workspaces)):
            return False
        if not set(observed_workspaces) <= set(mapped_workspaces):
            return False
        mapping_by_workspace = {item["workspace"]: item for item in mappings}
        for item in workspace_observations:
            mapping = mapping_by_workspace[item["workspace"]]
            if item.get("target") and item["target"] != mapping["target"]:
                return False

        ingress_observations = observations.get("ingress", [])
        observed_services = [item["service"] for item in ingress_observations]
        if len(observed_services) != len(set(observed_services)):
            return False
        if not set(observed_services) <= set(ingress_services):
            return False
        ingress_by_service = {item["service"]: item for item in ingress}
        for item in ingress_observations:
            route = ingress_by_service[item["service"]]
            if item["state"] == "available":
                if item["listener"]["port"] != route["listener_port"]:
                    return False
                if item["health"] != "healthy":
                    return False
    else:
        return False
    return True


def _read(relative: str) -> Any:
    path = CORPUS / relative
    if path.stat().st_size > MAX_DOCUMENT_BYTES:
        raise ValueError("document_size")
    return _strict_loads(path.read_text(encoding="utf-8"))


def _source_sections(vector: dict[str, Any]) -> set[str]:
    sections: set[str] = set()
    for item in vector["mapping"]:
        first_path = item["source_path"].split(",", 1)[0].strip()
        sections.add(first_path.split(".", 1)[0].split("[", 1)[0])
    return sections


def test_valid_profiles_and_compatibility_conversions() -> None:
    validator = _schema_validator()
    index = _read("index.json")
    assert index["id"] == "067-project"
    for relative in index["valid"]:
        doc = _read(relative)
        validator.validate(doc)
        assert _valid(doc, validator), relative
    for relative in index["compatibility"]:
        vector = _read(relative)
        converted = vector["converted"]
        validator.validate(converted)
        assert _valid(converted, validator), vector["id"]
        assert _source_sections(vector) == set(vector["source"]), vector["id"]
        assert vector["source_format"] in {"seif.runtime.v0", "seif.project-runtime.v1"}
        assert vector["mapping"]
    # Directly pin the key values most at risk during the E38 → v1 normalization.
    e38 = _read("compatibility/seif-runtime-v0-to-v1.json")
    assert e38["source"]["workspace_id"] == e38["converted"]["workspaces"][0]["identity"]["workspace_id"]
    assert e38["source"]["workspace_pins"] == e38["converted"]["runtime"]["source_pins"]["members"]
    assert e38["source"]["k8s"] == e38["converted"]["runtime"]["orchestration"]["k8s"]
    assert e38["source"]["machines"]["mini"]["k8s"] == e38["converted"]["runtime"]["resource_profiles"]["mini"]["k8s"]
    assert e38["source"]["ingress"]["port"] == e38["converted"]["runtime"]["ingress"]["port"]
    assert e38["source"]["object_store"]["buckets"] == e38["converted"]["runtime"]["object_storage"]["buckets"]
    e38_services = {item["name"]: item for item in e38["source"]["services"]}
    v1_services = {item["name"]: item for item in e38["converted"]["runtime"]["services"]}
    for name, source_service in e38_services.items():
        target = v1_services[name]
        assert target["image"]["reference"] == source_service.get("image", target["image"]["reference"])
        assert target["ports"][0]["container"] == source_service["port"]
        assert target.get("depends_on", []) == source_service.get("depends_on", [])
        assert target["health"] == source_service["health"]
        assert target.get("buckets", []) == source_service.get("buckets", [])
        if "member" in source_service:
            assert target["build"]["member"] == source_service["member"]
            assert target["build"]["dockerfile"] == source_service["image_dockerfile"]
            member_pin = next(member["pin_commit"] for member in e38["source"]["workspace_pins"]
                              if member["name"] == source_service["member"])
            assert target["build"]["source_commit"] == member_pin
            assert target["image"]["reference"].endswith(f":{member_pin[:12]}")
        if "database" in source_service:
            assert target["database"] == source_service["database"]
        if "migrate" in source_service:
            assert target["migration"] == source_service["migrate"]["command"]
        literal_env = {item["name"]: item["value"] for item in target["environment"] if item["kind"] == "literal"}
        reference_env = {item["name"] for item in target["environment"] if item["kind"] == "reference"}
        assert literal_env == source_service.get("env", {})
        assert reference_env == set(source_service.get("env_refs", []))
    assert e38["converted"]["runtime"]["resource_profiles"] == e38["source"]["machines"]
    # Pin project identity, separate stores, clone/pull and room isolation for the prototype conversion.
    project = _read("compatibility/project-runtime-v1-to-project-v1.json")
    assert project["source"]["project"]["slug"] == project["converted"]["project"]["slug"]
    assert len({workspace["store"].get("volume", workspace["store"].get("source_workspace_id"))
                for workspace in project["converted"]["workspaces"]}) == 2
    assert project["converted"]["workspaces"][1]["store"]["kind"] == "clone-pull"
    assert all(workspace["room"]["scope"] == "workspace-only" for workspace in project["converted"]["workspaces"])
    converted_inputs = project["converted"]["runtime"]["services"][0]["build"]["inputs"]
    assert [{key: item[key] for key in ("name", "path", "role")} for item in converted_inputs] == project["source"]["build"]["inputs"]
    assert project["converted"]["runtime"]["services"][0]["build"]["outputs"] == project["source"]["build"]["outputs"]
    assert project["converted"]["runtime"]["sync"]["observer_command"] == project["source"]["runtime"]["sync"]["observer_command"]
    for source_workspace, target_workspace in zip(project["source"]["workspaces"], project["converted"]["workspaces"]):
        assert target_workspace["root"] == source_workspace["root"]
        assert target_workspace["access"] == ("read" if source_workspace["access"] == "read-only-to-agents" else source_workspace["access"])
        assert target_workspace["room"] == source_workspace["room"]
        assert target_workspace["context"] == source_workspace["context"]


def test_simulation_mounts_and_ingress_conform_to_declared_and_observed_state() -> None:
    validator = _schema_validator()
    for relative in (
        "valid/simulation.json",
        "valid/simulation-unavailable.json",
        "valid/simulation-unresolved.json",
        "valid/simulation-member-source.json",
    ):
        document = _read(relative)
        validator.validate(document)
        assert _valid(document, validator), relative

    available = _read("valid/simulation.json")
    workstation = next(item for item in available["runtime"]["ingress"]
                       if item["service"] == "workstation")
    observed = next(item for item in available["runtime"]["observations"]["ingress"]
                    if item["service"] == "workstation")
    assert workstation["listener_port"] == observed["listener"]["port"] == 5173
    assert workstation["transports"] == ["http", "websocket", "tls-termination"]
    assert workstation["route"]["path"] == "/workstation"
    assert workstation["exposure"] == observed["access_scope"] == "tailnet-only"
    # Host-published Docker ports stay loopback-bound and are separate from tailnet Serve routes.
    workstation_service = next(item for item in available["runtime"]["services"]
                               if item["name"] == "workstation")
    assert workstation_service["ports"][0]["bind"] == "127.0.0.1"
    unresolved = _read("valid/simulation-unavailable.json")
    api_observation = next(item for item in unresolved["runtime"]["observations"]["ingress"]
                           if item["service"] == "api")
    assert api_observation["state"] == "unavailable"
    assert "no listener" in api_observation["detail"]
    workstation_observation = next(item for item in unresolved["runtime"]["observations"]["ingress"]
                                   if item["service"] == "workstation")
    assert workstation_observation["state"] == "unavailable"
    assert workstation_observation["health"] == "unhealthy"
    assert "route unavailable" in workstation_observation["detail"]
    mapping_observation = unresolved["runtime"]["observations"]["workspace_mappings"][0]
    assert mapping_observation["state"] == "unavailable"
    assert mapping_observation["provenance"] == "observed"
    assert "cannot access" in mapping_observation["detail"]
    unresolved_document = _read("valid/simulation-unresolved.json")
    unresolved_mapping = unresolved_document["runtime"]["observations"]["workspace_mappings"][0]
    assert unresolved_mapping["state"] == "unresolved"
    assert unresolved_mapping["provenance"] == "observed"
    assert "no registered host mapping" in unresolved_mapping["detail"]

    index = _read("index.json")
    invalid_ids = {case["id"] for case in _read("invalid/vectors.json")}
    assert set(index["coverage"]["simulation_profile"]["invalid_vectors"]) <= invalid_ids

    # The default profile stays private and cannot acquire a route implicitly.
    default = _read("valid/default.json")
    assert default["runtime"]["network"]["mode"] == "private"
    assert "ingress" not in default["runtime"]
    assert "workspace_mappings" not in default["runtime"]
    validator.validate(default)
    explicit_exposure = copy.deepcopy(default)
    explicit_exposure["runtime"]["ingress"] = available["runtime"]["ingress"]
    explicit_exposure["runtime"]["workspace_mappings"] = available["runtime"]["workspace_mappings"]
    assert not validator.is_valid(explicit_exposure)


def test_simulation_source_key_resolves_through_selected_workspace_v2() -> None:
    marker = _selected_workspace()
    assert marker["protocol"] == "SEIF-WORKSPACE-v2"
    selected_roots = _selected_workspace_roots(marker)
    assert selected_roots is not None
    assert selected_roots["inner-outter-context"] == "."
    assert selected_roots["seif-editor"] == "sources/seif-editor"
    assert selected_roots["seif-test-context-project"] == "sources/seif-test-context-project"

    selected_root_document = _read("valid/simulation.json")
    root_source = selected_root_document["runtime"]["workspace_mappings"][0]["source"]
    assert root_source["workspace"] == "inner-outter-context"
    assert root_source["workspace"] not in {item["key"] for item in selected_root_document["workspaces"]}
    assert _resolved_source_path(root_source, selected_roots) == (
        "/selected/inner-outter-context/simulations/ioc-g2-dev"
    )

    member_document = _read("valid/simulation-member-source.json")
    member_source = member_document["runtime"]["workspace_mappings"][0]["source"]
    assert member_source["workspace"] == "seif-test-context-project"
    assert member_source["workspace"] not in {item["key"] for item in member_document["workspaces"]}
    assert _resolved_source_path(member_source, selected_roots) == (
        "/selected/inner-outter-context/sources/seif-test-context-project"
    )

    sibling_marker = _selected_workspace(SIBLING_WORKSPACE_PATH)
    sibling_roots = _selected_workspace_roots(sibling_marker)
    assert sibling_roots is not None
    editor_source = {"workspace": "seif-editor", "path": "simulations/alpha"}
    assert _resolved_source_path(editor_source, sibling_roots, SIBLING_WORKSPACE_ROOT) == (
        "/selected/seif-editor/simulations/alpha"
    )
    context_source = {"workspace": "seif-test-context-project", "path": "."}
    assert _resolved_source_path(context_source, sibling_roots, SIBLING_WORKSPACE_ROOT) == (
        "/selected/.seif-editor/projects/seif-test-context-project"
    )
    assert _resolved_source_path(
        {"workspace": "seif-editor", "path": "../outside"},
        sibling_roots,
        SIBLING_WORKSPACE_ROOT,
    ) is None


def test_invalid_vectors_name_the_violated_rule() -> None:
    validator = _schema_validator()
    cases = _read("invalid/vectors.json")
    expected_rules = {"R1", "R3", "R4", "R5", "R6", "F1", "F2", "F3", "W5", "S1", "S2", "S3", "S4"}
    assert len(cases) >= 19
    for case in cases:
        assert case["expected"] == "invalid"
        assert case["rule"] in expected_rules
        assert not _valid(case["document"], validator), case["id"]


def test_default_modes_share_one_image_and_pin_semantically() -> None:
    validator = _schema_validator()
    doc = _read("valid/default.json")
    validator.validate(doc)
    services = doc["runtime"]["services"]
    assert [service["command"][-1] for service in services] == ["api", "studio", "workstation"]
    assert {component for service in services for component in service["components"]} >= {
        "cli", "daemon", "workstation", "studio", "langchain-seif-api"
    }
    for vector_id in ("default-divergent-image-reference", "default-divergent-image-pin"):
        invalid = next(case["document"] for case in _read("invalid/vectors.json") if case["id"] == vector_id)
        assert validator.is_valid(invalid), "JSON Schema cannot compare image identity across service items"
        assert not _valid(invalid, validator), "the conformance semantic validator enforces the F1 equality rule"
    empty_executable = copy.deepcopy(doc)
    empty_executable["runtime"]["services"][0]["command"] = [""]
    assert not validator.is_valid(empty_executable)
    assert not _valid(empty_executable, validator)
    empty_later_argument = copy.deepcopy(doc)
    empty_later_argument["runtime"]["services"][0]["command"] = ["seifrt", ""]
    validator.validate(empty_later_argument)
    assert _valid(empty_later_argument, validator)


def test_invalid_vector_mutations_are_detected() -> None:
    """Repair each negative vector once and confirm the independent check accepts it."""
    validator = _schema_validator()
    valid_full = _read("valid/full.json")
    cases = {case["id"]: case for case in _read("invalid/vectors.json")}
    for name, case in cases.items():
        repaired = copy.deepcopy(case["document"])
        if name == "inline-secret":
            repaired["runtime"]["credentials"][0].pop("value")
        elif name in {"absolute-host-path", "default-host-bind"}:
            repaired["runtime"]["services"][0]["volumes"][0]["source"] = {
                "kind": "volume", "name": "project-store"
            }
        elif name == "default-service-host-bind":
            repaired["runtime"]["services"][0]["volumes"].pop()
        elif name == "default-divergent-image-reference":
            repaired["runtime"]["services"][1]["image"]["reference"] = repaired["runtime"]["services"][0]["image"]["reference"]
        elif name == "default-divergent-image-pin":
            repaired["runtime"]["services"][1]["image"]["pin"] = copy.deepcopy(repaired["runtime"]["services"][0]["image"]["pin"])
        elif name == "default-workstation-host-placement":
            repaired["runtime"]["services"][2]["placement"] = "container"
        elif name == "default-service-command-missing":
            repaired["runtime"]["services"][0]["command"] = ["seifrt", "api"]
        elif name in {"default-service-command-empty", "default-service-command-empty-executable"}:
            repaired["runtime"]["services"][0]["command"] = ["seifrt", "api"]
        elif name == "default-required-component-missing":
            repaired["runtime"]["services"][0]["components"].append("cli")
        elif name == "full-missing-object-storage":
            minio = next(service for service in valid_full["runtime"]["services"]
                         if "object-storage" in service["components"])
            repaired["runtime"]["services"].append(copy.deepcopy(minio))
        elif name == "duplicate-workspace":
            repaired["workspaces"].pop()
        elif name == "missing-workspace-ref":
            repaired["relations"][0]["target_workspace_id"] = repaired["workspaces"][0]["identity"]["workspace_id"]
        elif name == "image-digest-pin":
            repaired["runtime"]["services"][0]["image"]["pin"] = {
                "kind": "commit", "value": "0d9c70e1a5208fcd0cb6a860a6eda67821237438"
            }
        elif name == "unsupported-network-mode":
            repaired["runtime"]["network"]["mode"] = "private"
        elif name == "k3s-image-without-digest":
            repaired["runtime"]["orchestration"]["k8s"]["k3s_image"] = _read("valid/full.json")["runtime"]["orchestration"]["k8s"]["k3s_image"]
        elif name == "k8s-in-default":
            repaired["runtime"].pop("orchestration")
        elif name == "k8s-host-port-out-of-range":
            repaired["runtime"]["resource_profiles"]["mini"]["k8s"]["host_port"] = 7340
        elif name == "simulation-undeclared-source-workspace":
            repaired["runtime"]["workspace_mappings"][0]["source"]["workspace"] = "seif-editor"
            repaired["runtime"]["workspace_mappings"][0]["source"]["path"] = "simulations/alpha"
        elif name == "simulation-project-workspace-key-is-not-registered-source":
            repaired["runtime"]["workspace_mappings"][0]["source"]["workspace"] = "inner-outter-context"
        elif name == "simulation-source-path-escapes-selected-member":
            repaired["runtime"]["workspace_mappings"][0]["source"]["path"] = "simulations/alpha"
        elif name == "simulation-undeclared-target-workspace":
            repaired["runtime"]["workspace_mappings"][0]["workspace"] = "main"
        elif name == "simulation-unsupported-git-metadata-strategy":
            repaired["runtime"]["workspace_mappings"][0]["git_metadata"]["strategy"] = "rewrite-worktree-pointer"
        elif name == "simulation-invalid-workspace-access":
            repaired["runtime"]["workspace_mappings"][0]["access"] = "read-write"
        elif name == "simulation-undeclared-ingress-service":
            repaired["runtime"]["ingress"][0]["service"] = "workstation"
        elif name == "simulation-listener-not-declared-by-service":
            repaired["runtime"]["ingress"][0]["listener_port"] = 5173
        elif name == "simulation-public-ingress":
            repaired["runtime"]["ingress"][0]["exposure"] = "tailnet-only"
        elif name == "simulation-available-with-unhealthy-listener":
            repaired["runtime"]["observations"]["ingress"][0].update({
                "state": "unavailable",
                "detail": "health probe failed; route unavailable",
            })
        else:
            raise AssertionError(f"unhandled invalid vector: {name}")
        validator.validate(repaired)
        assert _valid(repaired, validator), name


def test_strict_json_and_corpus_manifest() -> None:
    for raw in ('{"x":1,"x":2}', '{"x":9007199254740992}', '{"x":NaN}'):
        try:
            _strict_loads(raw)
        except (ValueError, json.JSONDecodeError):
            pass
        else:
            raise AssertionError(f"strict JSON accepted {raw}")
    manifest = _strict_loads(MANIFEST_PATH.read_text(encoding="utf-8"))
    matches = [entry for entry in manifest["entries"] if entry["id"] == "067-project"]
    assert len(matches) == 1
    assert matches[0]["path"] == "corpus/067-project/index.json"
    assert matches[0]["in_first_baseline"] is False
    assert matches[0]["sha256"] == hashlib.sha256((CORPUS / "index.json").read_bytes()).hexdigest()


def test_large_project_document_validates_under_one_second() -> None:
    path = CORPUS / "performance" / "large-document-200kb.json"
    size = path.stat().st_size
    assert 190_000 <= size <= 220_000
    started = time.perf_counter()
    document = _read("performance/large-document-200kb.json")
    validator = _schema_validator()
    validator.validate(document)
    assert _valid(document, validator)
    assert time.perf_counter() - started < 1.0


def test_in_memory_size_uses_rfc8785_canonical_bytes() -> None:
    assert rfc8785.dumps({"value": 1.0}) == b'{"value":1}'

