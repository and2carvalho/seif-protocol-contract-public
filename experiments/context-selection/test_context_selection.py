import hashlib
import json
import math
import os
import re
import subprocess
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, ValidationError, validators

HERE = Path(__file__).resolve().parent
SCHEMA_DIR = Path(
    os.environ.get(
        "SEIF_CONTEXT_SCHEMA_DIR",
        HERE.parents[2] / "seif-schema" / "experiments" / "context-selection",
    )
)


def read(path):
    return json.loads(path.read_text(encoding="utf-8"))


def digest(data):
    return hashlib.sha256(data).hexdigest()


def object_digest(value):
    return digest(json.dumps(value, sort_keys=True, ensure_ascii=False).encode())


def validator(name):
    schema = read(SCHEMA_DIR / (name + ".schema.json"))
    Draft202012Validator.check_schema(schema)
    return Draft202012Validator(schema)


def parse_policy(raw):
    def unique_keys(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise ValueError(f"duplicate policy key {key!r}")
            result[key] = value
        return result

    def invalid_constant(value):
        raise ValueError(f"invalid JSON constant {value!r}")

    # JSON Schema's integer type also accepts 1.0. The wire contract
    # requires integer literals for policy limits.
    integer_literals = Draft202012Validator.TYPE_CHECKER.redefine(
        "integer", lambda _, value: type(value) is int,
    )
    policy_validator = validators.extend(Draft202012Validator, type_checker=integer_literals)
    policy = json.loads(
        raw.decode("utf-8"), object_pairs_hook=unique_keys, parse_constant=invalid_constant,
    )
    policy_validator(read(SCHEMA_DIR / "context-policy.schema.json")).validate(policy)
    return policy


def validate_ranking(ranking, candidates):
    refs = set()
    for rank in ranking:
        ref = rank["ref"]
        score = rank["score"]
        if ref not in candidates or ref in refs or type(score) not in (int, float):
            raise ValueError("invalid rank")
        if not math.isfinite(score) or not 0 <= score <= 1:
            raise ValueError("invalid score")
        refs.add(ref)


def select(snapshot, ranked, policy_bytes=None):
    policy = parse_policy(policy_bytes) if policy_bytes is not None else None
    candidates = {item["ref"]: item for item in snapshot["candidates"]}
    strategy, version = ranked["strategy"], ranked["ranker_version"]
    if not isinstance(strategy, str) or not re.fullmatch(r"[a-z0-9_-]{1,80}", strategy):
        raise ValueError("invalid ranking strategy")
    if not isinstance(version, str) or not version:
        raise ValueError("invalid ranker version")
    validate_ranking(ranked["ranking"], candidates)
    verb = snapshot["verb"]
    policy_rule = policy["verbs"][verb] if policy else None
    budget = policy_rule["budget"] if policy else snapshot["budget"]
    selected, excluded, boundary = [], [], []
    used = 0
    per_layer = {}

    def identity(item):
        return {key: item[key] for key in ("ref", "locator", "digest")}

    def limit_reached(layer):
        limits = policy_rule["layer_limits"] if policy else {}
        return layer in limits and per_layer.get(layer, 0) >= limits[layer]

    def cost(item):
        return len(item["content"].encode())

    selected_refs = set()

    def add(item):
        nonlocal used
        layer = item["layer"]
        occurrence = dict(identity(item), cost=cost(item), layer=layer)
        if item["content"]:
            occurrence["content"] = item["content"]
        selected.append(occurrence)
        selected_refs.add(item["ref"])
        used += cost(item)
        per_layer[layer] = per_layer.get(layer, 0) + 1

    ranked_items = [(candidates[rank["ref"]], rank["score"]) for rank in ranked["ranking"]]
    minimum = policy_rule["min_relevance"] if policy else 0
    ranked_refs = {rank["ref"] for rank in ranked["ranking"]}
    required_items = ranked_items
    if minimum == 0:
        required_items = ranked_items + [
            (item, 0) for item in candidates.values() if item["ref"] not in ranked_refs
        ]
    requirements = []
    for layer in policy_rule["required_layers"] if policy else ():
        choices = [
            item for item, score in required_items
            if item["layer"] == layer and not limit_reached(layer) and score >= minimum
        ]
        if not choices:
            raise ValueError(f"required context layer {layer} cannot be satisfied")
        requirements.append((choices, min(map(cost, choices))))
    reserve = sum(min_cost for _, min_cost in requirements)
    if reserve > budget:
        raise ValueError("required context layers exceed budget")
    for choices, min_cost in requirements:
        reserve -= min_cost
        add(next(item for item in choices if cost(item) <= budget - used - reserve))

    for item, score in ranked_items:
        if item["ref"] in selected_refs:
            continue
        layer = item["layer"]
        if score < minimum:
            reason = rule = "min_relevance"
        elif limit_reached(layer):
            reason, rule = "layer_limit", f"layer_limits/{layer}"
        elif cost(item) > budget - used:
            reason = rule = "budget"
        else:
            add(item)
            continue
        omission = dict(identity(item), reason=reason)
        if policy:
            omission["rule"] = f"#/verbs/{verb}/{rule}"
        excluded.append(omission)

    for item in candidates.values():
        if item["ref"] not in ranked_refs and item["ref"] not in selected_refs:
            excluded.append(dict(identity(item), reason="not_ranked"))

    if policy is None or policy_rule["expand"]:
        for edge in snapshot.get("accepted_edges", []):
            origin, target, direction = edge["source"], edge["target"], "forward"
            if origin not in selected_refs:
                origin, target, direction = target, origin, "reverse"
            if origin in selected_refs and target not in selected_refs:
                boundary.append({
                    **identity(candidates[target]),
                    "from": origin,
                    "rel": edge["rel"],
                    "direction": direction,
                    "reason": "accepted_link",
                })

    trace = {
        "protocol": "SEIF-CONTEXT-SELECTION-v1",
        "verb": verb,
        "snapshot_digest": snapshot.get("snapshot_digest") or object_digest({
            "candidates": snapshot["candidates"], "accepted_edges": snapshot.get("accepted_edges", []),
        }),
        "strategy": ranked["strategy"],
        "ranker_version": ranked["ranker_version"],
        "budget": budget,
        "used": used,
        "budget_unit": "utf8_bytes",
        "cost_estimator": "utf8-bytes-v1",
        "selected": selected,
        "excluded": excluded,
        "boundary": boundary,
    }
    if policy:
        trace.update(profile=policy["profile"], policy_digest=digest(policy_bytes))
    return trace


def verify_trace(trace, snapshot):
    validator("context-selection").validate(trace)
    candidates = {item["ref"]: item for item in snapshot["candidates"]}
    selected = {item["ref"] for item in trace["selected"]}
    excluded = {item["ref"] for item in trace["excluded"]}
    assert len(selected) == len(trace["selected"])
    assert len(excluded) == len(trace["excluded"])
    assert selected.isdisjoint(excluded)
    assert selected | excluded == candidates.keys()
    assert trace["used"] == sum(item["cost"] for item in trace["selected"]) <= trace["budget"]
    for item in trace["selected"]:
        assert item.get("content", "") == candidates[item["ref"]]["content"]
        assert item["cost"] == len(candidates[item["ref"]]["content"].encode())
    for item in trace["selected"] + trace["excluded"] + trace["boundary"]:
        source = candidates[item["ref"]]
        assert item["locator"] == source["locator"]
        assert item["digest"] == source["digest"]
    for door in trace["boundary"]:
        assert door["from"] in selected
        assert any(
            edge["rel"] == door["rel"]
            and (
                (edge["source"], edge["target"])
                if door["direction"] == "forward"
                else (edge["target"], edge["source"])
            ) == (door["from"], door["ref"])
            for edge in snapshot["accepted_edges"]
        )


def load_fixture(name):
    fixture = read(HERE / name)
    for item in fixture["candidates"]:
        # These standalone fixtures define the source as the UTF-8 content bytes.
        item["digest"] = digest(item["content"].encode())
    return fixture


VECTORS = load_fixture("selection-vectors.json")
GURU = load_fixture("guru-routing.json")


@pytest.mark.parametrize("ranked", VECTORS["rankers"], ids=lambda ranked: ranked["strategy"])
def test_common_selection_contract(ranked):
    trace = select(VECTORS, ranked)
    verify_trace(trace, VECTORS)
    assert [item["ref"] for item in trace["selected"]] == ranked["selected"]
    assert {item["ref"]: item["reason"] for item in trace["excluded"]} == ranked["excluded"]
    assert [
        {key: door[key] for key in ("from", "ref", "rel", "direction")}
        for door in trace["boundary"]
    ] == ranked["boundary"]
    assert not any(ref in json.dumps(trace) for ref in VECTORS["ineligible_refs"])


@pytest.mark.parametrize("ranking", VECTORS["invalid_rankings"] + [[
    {"ref": "memo-b", "score": math.inf}
]])
def test_ranker_cannot_invent_eligible_refs_or_scores(ranking):
    ranked = dict(VECTORS["rankers"][0], ranking=ranking)
    with pytest.raises(ValueError):
        select(VECTORS, ranked)


@pytest.mark.parametrize("profile", GURU["profiles"])
def test_guru_policy_selects_routing_guidance(profile):
    policy = read(HERE / (profile + ".json"))
    validator("context-policy").validate(policy)
    ranked = {
        "strategy": "fixture-stub",
        "ranker_version": "1",
        "ranking": [{"ref": item["ref"], "score": 1} for item in GURU["candidates"]],
    }
    trace = select(GURU, ranked, (HERE / (profile + ".json")).read_bytes())
    verify_trace(trace, GURU)
    expected = GURU["profiles"][profile]
    assert [item["ref"] for item in trace["selected"]] == expected["selected"]
    assert {item["ref"]: item["rule"] for item in trace["excluded"]} == expected["excluded"]


def test_policy_change_preserves_separate_approval_authority():
    policy_schema = validator("context-policy")
    policy = read(HERE / "guru-verificador.json")
    ranked = {
        "strategy": "fixture-stub",
        "ranker_version": "1",
        "ranking": [{"ref": item["ref"], "score": 1} for item in GURU["candidates"]],
    }
    authority = read(HERE / "guru-approval-authority.json")

    def may_approve(principal):
        return principal in authority["allowed_principals"]

    def assert_approval():
        assert may_approve("fixture-reviewer")
        assert not may_approve("fixture-implementer")

    assert_approval()
    original = select(GURU, ranked, (HERE / "guru-verificador.json").read_bytes())
    policy["verbs"]["review"]["layer_limits"] = {"memo": 1, "invariant": 0}
    policy["verbs"]["review"]["required_layers"] = ["memo"]
    revised = select(GURU, ranked, json.dumps(policy).encode())
    assert original["selected"] != revised["selected"]
    assert original["policy_digest"] != revised["policy_digest"]
    assert_approval()

    policy["approve"] = {"allow": ["fixture-implementer"]}
    with pytest.raises(ValidationError):
        policy_schema.validate(policy)


def test_selection_schema_rejects_unbound_relation_and_malformed_digest():
    trace = select(VECTORS, VECTORS["rankers"][0])
    selection_schema = validator("context-selection")
    with pytest.raises(ValidationError):
        selection_schema.validate(dict(trace, snapshot_digest="f" * 64 + "\n"))
    trace["selected"][0]["rel"] = "depends_on"
    with pytest.raises(ValidationError):
        selection_schema.validate(trace)


def write_envelope(path, protocol, id_field, item_id, body, **metadata):
    path.parent.mkdir(parents=True, exist_ok=True)
    header = {
        "protocol": protocol,
        id_field: item_id,
        "classification": "INTERNAL",
        "instruction": "Disposable contract test fixture",
        **metadata,
    }
    lines = [f"{key}: {json.dumps(value)}" for key, value in header.items()]
    path.write_text("---\n" + "\n".join(lines) + "\n---\n" + body + "\n", encoding="utf-8")


@pytest.fixture
def guru_workspace(tmp_path):
    (tmp_path / "workspace.seif.json").write_text(json.dumps({
        "protocol": "SEIF-WORKSPACE-v2",
        "workspace_id": "ws_guru_context_fixture",
        "status": "initialized",
        "members": [],
        "share_allowlist": {"allow": ["memos", "modules", "coherence"]},
    }))
    store = tmp_path / ".seif"
    memo, invariant = GURU["candidates"]
    write_envelope(
        store / "memos" / (memo["ref"] + ".md"),
        "SEIF-MEMO-v1", "memo_id", memo["ref"], memo["content"],
        content_type="text/markdown",
    )
    write_envelope(
        store / "coherence" / "product-invariant-registry.seif",
        "SEIF-PIR-v1", "module_id", "product-invariant-registry",
        json.dumps({
            "invariants": [{
                "id": invariant["ref"],
                "statement": invariant["content"],
                "status": "RATIFIED",
            }],
        }, ensure_ascii=False),
    )
    return tmp_path


@pytest.mark.parametrize("profile", GURU["profiles"])
def test_native_cli_emits_selection_contract(profile, cli):
    trace = cli(
        "ctx", "select", GURU["query"], "--policy", str(HERE / (profile + ".json")),
        "--profile", profile, "--verb", GURU["verb"],
    )
    validator("context-selection").validate(trace)
    expected = GURU["profiles"][profile]
    assert trace["profile"] == profile
    assert (trace["strategy"], trace["ranker_version"]) == ("term-overlap", "go-v1")
    assert trace["policy_digest"] == digest((HERE / (profile + ".json")).read_bytes())
    assert [item["ref"] for item in trace["selected"]] == expected["selected"]
    assert {item["ref"]: item["rule"] for item in trace["excluded"]} == expected["excluded"]
    assert trace["used"] == sum(item["cost"] for item in trace["selected"]) <= trace["budget"]


@pytest.fixture
def cli(guru_workspace):
    binary = os.environ.get("SEIF_CONTEXT_CLI_BIN")
    if not binary:
        pytest.skip("set SEIF_CONTEXT_CLI_BIN to the C3 experimental Go binary")
    home = guru_workspace / "fixture-home"
    home.mkdir()
    env = {
        "PATH": os.defpath,
        "HOME": str(home),
        "XDG_CACHE_HOME": str(home / "cache"),
        "XDG_CONFIG_HOME": str(home / "config"),
        "XDG_DATA_HOME": str(home / "data"),
    }

    def invoke(*args, ok=True, as_json=True):
        result = subprocess.run(
            [binary, *args, "--workspace", str(guru_workspace)],
            cwd=guru_workspace,
            env=env,
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert (result.returncode == 0) == ok, result.stderr
        return json.loads(result.stdout) if as_json else result.stderr

    return invoke


def test_cli_and_reference_selection_and_expansion(cli, guru_workspace):
    source = {}
    store = guru_workspace / ".seif"
    for ref, description in (("memo-tiny", "parityword á"), ("memo-large", "parityword " + "á" * 512)):
        source[ref] = store / "memos" / (ref + ".md")
        write_envelope(source[ref], "SEIF-MEMO-v1", "memo_id", ref, description)
    source["pending-parent"] = store / "modules/pending/parent.seif"
    write_envelope(
        source["pending-parent"], "SEIF-PENDING-v1", "module_id", "pending-parent",
        json.dumps({
            "title": "frontier parityword",
            "_amendments": [{
                "id": "accepted-entry",
                "review_result": "accepted",
                "links": [
                    {"rel": "depends_on", "target": {"type": "memo", "id": ref}}
                    for ref in ("memo-tiny", "memo-large")
                ],
            }],
        }),
    )
    project = cli("ctx", "compile-store")
    validator("context-project").validate(project)
    assert project["edges"] == [
        {"from": "pending-parent", "to": ref, "rel": "depends_on"}
        for ref in ("memo-large", "memo-tiny")
    ]

    policy = {
        "protocol": "SEIF-CONTEXT-POLICY-v1",
        "profile": "contract",
        "verbs": {"review": {
            "expand": True, "layer_limits": {}, "min_relevance": 0.5,
            "budget": 4096, "max_age_seconds": 300, "required_layers": [],
        }},
    }
    policy_file = guru_workspace / "contract.json"
    selection_command = ("ctx", "select", "frontier parityword", "--profile", "contract", "--verb", "review")

    def install():
        raw = (json.dumps(policy, indent=2, ensure_ascii=False) + "\n").encode()
        policy_file.write_bytes(raw)
        validator("context-policy").validate(policy)
        report = cli("gov", "context-policy", "set", "contract", str(policy_file))
        assert report["policy_digest"] == digest(raw)
        return raw

    # Read projected content through its normal entry point. Keep the backend
    # projection and ranker fixture separate from the reference policy selector.
    install()
    broad = cli(*selection_command)
    projected = {item["ref"]: item["content"] for item in broad["selected"]}
    assert set(projected) == source.keys()
    snapshot = {
        "verb": "review",
        "snapshot_digest": project["snapshot_digest"],
        "candidates": [dict(node, content=projected.get(node["ref"], "")) for node in project["nodes"]],
        "accepted_edges": [
            {"source": edge["from"], "target": edge["to"], "rel": edge["rel"]}
            for edge in project["edges"]
        ],
    }
    nodes = {item["ref"]: item for item in snapshot["candidates"]}
    for ref, path in source.items():
        assert nodes[ref]["digest"] == digest(path.read_bytes())
        assert nodes[ref]["cost"] == len(projected[ref].encode())

    hits = [{"ref": "pending-parent", "score": 1}] + [
        {"ref": ref, "score": 0.5} for ref in ("memo-large", "memo-tiny")
    ]
    assert {item["reason"] for item in broad["excluded"]} == {"not_ranked"}
    ranked = {"strategy": "term-overlap", "ranker_version": "go-v1", "ranking": hits}
    rules = policy["verbs"]["review"]
    rules.update(
        min_relevance=0.75, budget=nodes["pending-parent"]["cost"] + nodes["memo-tiny"]["cost"],
        required_layers=["pending"],
    )
    raw = install()
    trace = cli(*selection_command, "--session", "expand-budget")
    expected = select(snapshot, ranked, raw)
    expected["excluded_counts"] = project["excluded_counts"]
    verify_trace(trace, snapshot)
    assert trace == expected

    def expand(ref, session, reason, ok=False):
        event = cli("ctx", "expand", ref, "--session", session, ok=ok)
        validator("context-expansion").validate(event)
        assert event["reason"] == reason
        assert event["status"] == ("opened" if ok else "denied")
        assert event["snapshot_digest"] == trace["snapshot_digest"]
        assert event["policy_digest"] == trace["policy_digest"]
        assert event["request_digest"] == digest(
            ("seif-context-expansion-request-v1\0" + trace["snapshot_digest"] + "\0" + ref).encode()
        )
        assert event["policy_source"] == "installed"
        assert event["used"] + event["remaining"] == trace["budget"]
        return event

    denied = expand("memo-large", "expand-budget", "budget")
    assert denied["used"] == trace["used"]
    assert denied["cost"] == 0
    retry = expand("memo-large", "expand-budget", "budget")
    assert retry["seq"] == denied["seq"]
    assert retry["count"] == 2
    opened = expand("memo-tiny", "expand-budget", "accepted_link", ok=True)
    assert opened["door"] == next(door for door in trace["boundary"] if door["ref"] == "memo-tiny")
    assert opened["content"] == projected["memo-tiny"]
    assert opened["cost"] == nodes["memo-tiny"]["cost"]
    assert opened["remaining"] == 0
    assert expand("memo-tiny", "expand-budget", "already_expanded")["used"] == opened["used"]

    cli(*selection_command, "--session", "stale-policy")
    # Reformatting preserves policy semantics while changing its exact bytes.
    policy_file.write_text(json.dumps(policy))
    cli("gov", "context-policy", "set", "contract", str(policy_file))
    assert expand("memo-tiny", "stale-policy", "stale_policy")["used"] == trace["used"]

    install()
    cli(*selection_command, "--session", "stale-snapshot")
    with source["memo-tiny"].open("a", encoding="utf-8") as file:
        file.write("updated content\n")
    assert expand("memo-tiny", "stale-snapshot", "stale_snapshot")["used"] == trace["used"]

    rules["layer_limits"] = {"memo": 0}
    install()
    capped = cli(*selection_command, "--session", "capped")
    assert [door["ref"] for door in capped["boundary"]] == ["memo-large", "memo-tiny"]
    tiny = next(item for item in capped["excluded"] if item["ref"] == "memo-tiny")
    assert (tiny["reason"], tiny["rule"]) == ("min_relevance", "#/verbs/review/min_relevance")
    event = cli("ctx", "expand", "memo-tiny", "--session", "capped", ok=False)
    validator("context-expansion").validate(event)
    assert event["reason"] == "layer_limit"
    assert event["cost"] == 0

    rules.update(min_relevance=0, required_layers=["pending"], layer_limits={})
    install()
    no_overlap = cli(
        "ctx", "select", "unmatchedquery", "--profile", "contract", "--verb", "review",
    )
    assert [item["ref"] for item in no_overlap["selected"]] == ["pending-parent"]
    assert {item["reason"] for item in no_overlap["excluded"]} == {"not_ranked"}


def test_cli_read_profile_is_independent_of_approval(cli, guru_workspace):
    registry = guru_workspace / ".seif/coherence/product-invariant-registry.seif"
    original = registry.read_bytes()
    statement = guru_workspace / "statement.txt"
    statement.write_text("Revision requested by the fixture.")
    new_id = "INV-GURU-REVISION"
    old_id = GURU["candidates"][1]["ref"]
    messages = []
    reads = []
    for profile in GURU["profiles"]:
        policy = HERE / (profile + ".json")
        cli("gov", "context-policy", "set", profile, str(policy))
        reads.append(cli("ctx", "select", GURU["query"], "--profile", profile, "--verb", GURU["verb"]))
        fake_approval = guru_workspace / ".seif/modules/context-policies" / (profile + ".json")
        messages.append(cli(
            "gov", "invariant", "supersede", old_id, "--by", new_id,
            "--statement-file", str(statement), "--approval", str(fake_approval),
            ok=False, as_json=False,
        ))
        assert registry.read_bytes() == original
    assert reads[0]["selected"] != reads[1]["selected"]
    assert all("does not resolve to a readable decision in this store" in message for message in messages)

    bad_policy = read(HERE / "guru-verificador.json")
    bad_policy["approve"] = {"allow": ["fixture-implementer"]}
    path = guru_workspace / "invalid-policy.json"
    path.write_text(json.dumps(bad_policy))
    cli("gov", "context-policy", "set", "guru-verificador", str(path), ok=False, as_json=False)
    assert cli("ctx", "select", GURU["query"], "--profile", "guru-verificador", "--verb", GURU["verb"]) == reads[1]


def test_required_layers_reserve_budget_in_policy_order():
    ranked = {
        "strategy": "fixture-stub",
        "ranker_version": "1",
        "ranking": [
            {"ref": "memo-a", "score": 1},
            {"ref": "memo-b", "score": 0.8},
            {"ref": "pending-c", "score": 0.5},
        ],
    }
    candidates = [
        dict(item, content="too large" if item["ref"] == "memo-a" else item["content"])
        for item in VECTORS["candidates"]
    ]
    candidates[0]["digest"] = digest(candidates[0]["content"].encode())
    snapshot = dict(VECTORS, candidates=candidates)
    policy = read(HERE / "guru-implementador.json")
    rule = policy["verbs"]["review"]
    rule.update(budget=9, required_layers=["memo", "pending"], min_relevance=0.5)
    trace = select(snapshot, ranked, json.dumps(policy).encode())
    verify_trace(trace, snapshot)
    assert [item["ref"] for item in trace["selected"]] == ["memo-b", "pending-c"]
    assert trace["used"] == 9
    rule["budget"] = 8
    with pytest.raises(ValueError, match="exceed budget"):
        select(snapshot, ranked, json.dumps(policy).encode())


@pytest.mark.parametrize(
    ("original", "invalid"),
    [
        (b'"protocol":', b'"PROTOCOL":'),
        (b'"expand": true', b'"expand": false, "expand": true'),
        (b'"budget": 4096', b'"budget": 9007199254740992'),
        (b'"budget": 4096', b'"budget": 4096.0'),
        (b'"memo": 1', b'"memo": null'),
        (b'"min_relevance": 0', b'"min_relevance": NaN'),
    ],
    ids=[
        "uppercase-key", "duplicate-key", "unsafe-integer", "decimal-number", "null-limit",
        "non-json-number",
    ],
)
def test_policy_wire_validation(cli, guru_workspace, original, invalid):
    valid = (HERE / "guru-implementador.json").read_bytes()
    raw = valid.replace(original, invalid)
    assert raw != valid
    with pytest.raises((ValueError, ValidationError)):
        parse_policy(raw)
    path = guru_workspace / "malformed-policy.json"
    path.write_bytes(raw)
    cli("gov", "context-policy", "set", "guru-implementador", str(path), ok=False, as_json=False)
