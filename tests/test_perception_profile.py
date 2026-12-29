"""Candidate perception profile contract: corpus 061 checked by an independent minimal implementation.

The corpus is outside the conformance baseline. The test needs no network. It reads JSON with its
own strict reader, validates the candidate schemas of seif-schema/experiments/perception when that
checkout sits next to this one, and implements the semantic rules Q1 to Q13 of
seif-protocol/spec/core/perception-profile.md from scratch. A perspective that carries a resolution
is checked with the rules P2 to P8 of corpus 060 (the helpers of tests/test_perspective.py) and with
the rules of the resolution.

Every invalid case lists the exact set of codes it must produce: Q1 for the reading, then SCHEMA when
the schema refuses the file, otherwise the semantic rules it breaks.
"""

from __future__ import annotations

import json
import re
from datetime import datetime
from pathlib import Path

import pytest

from tests.test_perspective import digest, jcs
from tests.test_perspective import read
from tests.test_perspective import semantic_rules as perspective_rules

ROOT = Path(__file__).resolve().parents[1]
CORPUS_DIR = ROOT / "corpus/061-perception-profile"
INDEX = json.loads((CORPUS_DIR / "index.json").read_text(encoding="utf-8"))
CASES = INDEX["cases"]
SCHEMA_ROOT = ROOT.parent / "seif-schema/experiments/perception"
PERSPECTIVE_ROOT = ROOT.parent / "seif-schema/experiments/perspective"
GRAPH_ROOT = ROOT.parent / "seif-schema/experiments/environment-graph"
SPEC = ROOT.parent / "seif-protocol/spec/core/perception-profile.md"

SEMANTIC = tuple(f"Q{n}" for n in range(2, 14))
WIRE = {
    "profile": "profile-v1.schema.json",
    "resolution": "resolution-v1.schema.json",
    "event": "event-v1.schema.json",
}
STOP_WORDS = ("stopped", "dead", "idle", "failed", "finished", "completed", "terminated")


# --------------------------------------------------------------------------- schema


class Schemas:
    def __init__(self):
        import jsonschema
        from referencing import Registry, Resource

        roots = (SCHEMA_ROOT, PERSPECTIVE_ROOT, GRAPH_ROOT)
        if not all(r.is_dir() for r in roots):
            pytest.skip("candidate schema checkout unavailable")
        files = [p for r in roots for p in sorted(r.glob("*.schema.json"))]
        loaded = [json.loads(p.read_text(encoding="utf-8")) for p in files]
        registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in loaded)
        self.validators = {}
        for fmt, name in WIRE.items():
            root = json.loads((SCHEMA_ROOT / name).read_text(encoding="utf-8"))
            self.validators[fmt] = jsonschema.Draft202012Validator(root, registry=registry)
        persp = json.loads((PERSPECTIVE_ROOT / "perspective-v1.schema.json").read_text(encoding="utf-8"))
        self.validators["perspective"] = jsonschema.Draft202012Validator(persp, registry=registry)

    def valid(self, fmt: str, value) -> bool:
        return self.validators[fmt].is_valid(value)


_SCHEMAS: Schemas | None = None


def schemas() -> Schemas:
    global _SCHEMAS
    if _SCHEMAS is None:
        _SCHEMAS = Schemas()
    return _SCHEMAS


# --------------------------------------------------------------------------- rules


def when(text: str) -> datetime:
    assert text.endswith("Z"), text
    return datetime.fromisoformat(text[:-1] + "+00:00")


def b(text: str) -> bytes:
    return text.encode("utf-8")


def strings_of(value):
    if isinstance(value, str):
        yield value
    elif isinstance(value, dict):
        for k, v in value.items():
            yield k
            yield from strings_of(v)
    elif isinstance(value, list):
        for v in value:
            yield from strings_of(v)


def profile_rules(doc) -> set[str]:
    out: set[str] = set()
    ids = [p["id"] for p in doc["profiles"]]
    if [b(i) for i in ids] != sorted({b(i) for i in ids}):
        out.add("Q2")
    for p in doc["profiles"]:
        for key in ("signals", "events"):
            items = [i["id"] for i in p[key]]
            if [b(i) for i in items] != sorted({b(i) for i in items}):
                out.add("Q2")
        everything = [i["id"] for i in p["signals"] + p["events"]]
        if len(everything) != len(set(everything)):
            out.add("Q2")
        for item in p["signals"] + p["events"]:
            stop = item["stop"]
            if item["validity_seconds"] < item["interval_seconds"]:
                out.add("Q3")
            if not stop["when"] and stop["at"] is None:
                out.add("Q3")
            if len(stop["when"]) != len(set(stop["when"])):
                out.add("Q3")
            if "claim-released" in stop["when"] and item.get("signal") != "claim_renewal":
                out.add("Q3")
    # Q4 is the schema: closed objects and closed sets. A validator that does not run it applies
    # the same check itself (see test_q4_is_what_the_schema_enforces).
    if overlapping(doc["profiles"]):
        out.add("Q5")
    return out


def overlapping(profiles) -> bool:
    def overlap(a, b_):
        if a["consumer"]["kind"] != b_["consumer"]["kind"]:
            return False
        pairs = [
            (a["consumer"]["client"], b_["consumer"]["client"]),
            (a["consumer"]["role"], b_["consumer"]["role"]),
            (a["task"]["cycle_id"], b_["task"]["cycle_id"]),
        ]
        return all(x is None or y is None or x == y for x, y in pairs)

    return any(overlap(profiles[i], profiles[j]) for i in range(len(profiles)) for j in range(i + 1, len(profiles)))


def resolution_rules(doc) -> set[str]:
    out: set[str] = set()
    now = when(doc["observed_at"])
    scope = doc["scope"]

    # Q8
    if doc["profile"] is None:
        if doc["reason"] is None or doc["items"]:
            out.add("Q8")
    elif doc["reason"] is not None:
        out.add("Q8")

    # Q9
    ids = [i["id"] for i in doc["items"]]
    if [b(i) for i in ids] != sorted({b(i) for i in ids}):
        out.add("Q9")

    for item in doc["items"]:
        req, allowed, enabled, eff = item["requested"], item["allowed"], item["enabled"], item["effective"]

        # Q6 · the chain
        if not allowed["allowed"]:
            if (
                allowed["reason"] is None
                or allowed["granted"] is not None
                or enabled != {"enabled": False, "reason": "NOT_ALLOWED"}
                or eff["state"] != "unknown"
                or eff["reason"] != "NOT_ALLOWED"
            ):
                out.add("Q6")
        else:
            granted = allowed["granted"]
            if granted is None:
                out.add("Q6")
            else:
                lowered = granted["validity_seconds"] < req["validity_seconds"]
                if (
                    granted["interval_seconds"] != req["interval_seconds"]
                    or granted["validity_seconds"] > req["validity_seconds"]
                    or granted["validity_seconds"] < granted["interval_seconds"]
                    or (allowed["reason"] == "CLAMPED") != lowered
                ):
                    out.add("Q6")
            if enabled["reason"] == "NOT_ALLOWED":
                out.add("Q6")
        if enabled["enabled"] is True and not allowed["allowed"]:
            out.add("Q6")

        # Q7 · evidence
        state = eff["state"]
        if state in ("fresh", "stale"):
            needed = ("source", "observed_at", "validity_from", "valid_until")
            if any(eff[k] is None for k in needed):
                out.add("Q7")
            else:
                observed, until = when(eff["observed_at"]), when(eff["valid_until"])
                if state == "fresh" and not (observed <= now < until):
                    out.add("Q7")
                if state == "stale" and not now >= until:
                    out.add("Q7")
        elif state == "unknown":
            if eff["valid_until"] is not None or eff["reason"] is None:
                out.add("Q7")
        else:
            out.add("Q7")

        # Q10 · scope
        rs = req["scope"]
        if scope["workspace"] is None:
            if allowed["allowed"] or allowed["reason"] != "WORKSPACE_NOT_RESOLVED":
                out.add("Q10")
            continue
        other_ws = rs["workspace"] not in ("own", scope["workspace"])
        other_task = rs["task"] not in ("own", scope["task"])
        expected = "SCOPE_OTHER_WORKSPACE" if other_ws else "SCOPE_OTHER_TASK" if other_task else None
        if expected is not None:
            if allowed["allowed"] or allowed["reason"] != expected:
                out.add("Q10")
        elif allowed["reason"] in ("SCOPE_OTHER_WORKSPACE", "SCOPE_OTHER_TASK"):
            out.add("Q10")
    return out


def event_rules(doc, others=()) -> set[str]:
    out: set[str] = set()
    kind = doc["kind"]
    if kind in ("change", "stopped"):
        if doc["previous_counter"] != doc["counter"] - 1 or doc["counter"] < 2:
            out.add("Q11")
    if kind == "resync":
        out |= resolution_rules(doc["snapshot"])
    for change in doc["changes"]:
        if change["kind"] == "state" and change["from"] == change["to"]:
            out.add("Q12")
        if change["kind"] == "failure" and (change["count"] is None or change["count"] < 1):
            out.add("Q12")
    texts = list(strings_of(doc))
    if any(o and o in t for o in others for t in texts):
        out.add("Q13")
    return out


def perspective_with_perception_rules(doc, others=()) -> set[str]:
    """P2 to P8 of corpus 060 and the rules of the resolution it carries."""
    out = set(perspective_rules(doc, others))
    perception = doc.get("perception")
    if perception is not None:
        out |= resolution_rules(perception)
        if perception["scope"] != {
            "workspace": doc["situation"]["workspace"],
            "task": doc["situation"]["task"]["cycle_id"],
        }:
            out.add("Q10")
    return out


def semantic(fmt: str, doc, others=()) -> set[str]:
    if fmt == "profile":
        return profile_rules(doc)
    if fmt == "resolution":
        return resolution_rules(doc)
    if fmt == "event":
        return event_rules(doc, others)
    return perspective_with_perception_rules(doc, others)


def check_value(fmt: str, doc, others=()) -> set[str]:
    if not schemas().valid(fmt, doc):
        return {"SCHEMA"}
    return semantic(fmt, doc, others)


def check_case(case) -> set[str]:
    value, findings = read((CORPUS_DIR / case["path"]).read_bytes())
    codes = {"Q1"} if findings else set()
    return codes | check_value(case["format"], value, case.get("others", ()))


# --------------------------------------------------------------------------- tests

VALID = [c for c in CASES if c["valid"]]
INVALID = [c for c in CASES if not c["valid"]]


def load(case):
    value, findings = read((CORPUS_DIR / case["path"]).read_bytes())
    assert not findings, findings
    return value


def load_lenient(case):
    return read((CORPUS_DIR / case["path"]).read_bytes())[0]


def case_named(case_id):
    return next(c for c in CASES if c["id"] == case_id)


def test_corpus_metadata():
    assert INDEX["protocol"] == "SEIF-PERCEPTION-PROFILE-v1"
    assert INDEX["status"] == "candidate"
    assert INDEX["outside_conformance_baseline"] is True
    assert INDEX["license"] == "CC0-1.0"
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids)) or len({(c["format"], c["id"]) for c in CASES}) == len(ids)
    assert {c["format"] for c in CASES} == {"profile", "resolution", "event", "perspective"}


def test_every_file_of_the_corpus_is_a_case():
    on_disk = {str(p.relative_to(CORPUS_DIR)) for p in CORPUS_DIR.rglob("*.json") if p.name != "index.json"}
    assert on_disk == {c["path"] for c in CASES}


def test_every_rule_has_an_invalid_case():
    """Q4 is the closed objects and sets of the schema, so its cases are SCHEMA cases (see
    test_q4_is_what_the_schema_enforces). Every other rule has a case of its own."""
    covered = set().union(*(set(c["rules"]) for c in INVALID))
    wanted = (set(SEMANTIC) - {"Q4"}) | {"SCHEMA", "Q1"}
    assert covered >= wanted, wanted - covered


Q4_CASES = (
    "allow-property-on-the-profile",
    "grant-of-capabilities",
    "authorize-on-an-item",
    "credential-in-the-consumer",
)


@pytest.mark.parametrize("case_id", Q4_CASES)
def test_q4_is_what_the_schema_enforces(case_id):
    """The schema refuses a property that could grant or authorize. A validator that does not run
    the schema checks the same: every property is one that the profile defines."""
    case = case_named(case_id)
    assert case["rules"] == ["SCHEMA"]
    allowed_keys = {"id", "consumer", "task", "signals", "events"}
    doc = load_lenient(case)
    unknown = [set(p) - allowed_keys for p in doc["profiles"]]
    items = [
        set(i) - {"id", "signal", "source", "interval_seconds", "validity_seconds", "scope", "stop", "on_failure"}
        for p in doc["profiles"]
        for i in p["signals"] + p["events"]
    ]
    consumers = [set(p["consumer"]) - {"kind", "client", "role"} for p in doc["profiles"]]
    assert any(unknown) or any(items) or any(consumers)


@pytest.mark.parametrize("case", VALID, ids=lambda c: c["id"])
def test_valid_case(case):
    value, findings = read((CORPUS_DIR / case["path"]).read_bytes())
    assert not findings
    assert check_value(case["format"], value) == set()
    assert case["digest"] == digest(value)
    assert schemas().valid(case["format"], value)


@pytest.mark.parametrize("case", INVALID, ids=lambda c: c["id"])
def test_invalid_case(case):
    assert check_case(case) == set(case["rules"]), case["note"]


@pytest.mark.parametrize("case", [c for c in INVALID if c["rules"] not in (["SCHEMA"], ["Q1", "SCHEMA"])], ids=lambda c: c["id"])
def test_a_case_with_a_q_code_passes_the_schema(case):
    value, _ = read((CORPUS_DIR / case["path"]).read_bytes())
    assert schemas().valid(case["format"], value)


@pytest.mark.parametrize("case", [c for c in INVALID if c["rules"] == ["SCHEMA"]], ids=lambda c: c["id"])
def test_a_schema_case_is_refused_by_the_schema_alone(case):
    value, findings = read((CORPUS_DIR / case["path"]).read_bytes())
    assert not findings
    assert not schemas().valid(case["format"], value)


def test_the_profile_never_authorizes():
    """No valid profile has a key that grants, allows or authorizes, at any depth."""
    forbidden = {"allow", "allowed", "grant", "granted", "authorize", "authorized", "permission",
                 "permissions", "capability", "capabilities", "token", "credential", "secret", "password"}

    def keys(node):
        if isinstance(node, dict):
            for k, v in node.items():
                yield k
                yield from keys(v)
        elif isinstance(node, list):
            for v in node:
                yield from keys(v)

    for case in (c for c in VALID if c["format"] == "profile"):
        assert not forbidden & set(keys(load(case))), case["id"]


def test_a_profile_that_asks_for_another_task_is_a_valid_request_and_a_refused_one():
    request = load(case_named("profile-another-task-is-a-request"))
    item = request["profiles"][0]["signals"][0]
    assert item["scope"] == {"task": "c99", "workspace": "ws_ffffffffffffffff"}
    refusal = load(case_named("resolution-both-scopes-other"))["items"][0]
    assert refusal["allowed"]["allowed"] is False and refusal["allowed"]["reason"] == "SCOPE_OTHER_WORKSPACE"
    assert refusal["enabled"] == {"enabled": False, "reason": "NOT_ALLOWED"}
    assert refusal["effective"]["state"] == "unknown"


def test_a_denied_item_observes_nothing():
    for case in (c for c in VALID if c["format"] in ("resolution", "perspective")):
        doc = load(case)
        doc = doc.get("perception") or doc
        if "items" not in doc:
            continue
        for item in doc["items"]:
            if not item["allowed"]["allowed"]:
                assert item["effective"]["state"] == "unknown" and item["effective"]["source"] is None, case["id"]
                assert item["enabled"]["enabled"] is False, case["id"]


def test_an_expired_signal_is_stale_and_no_valid_case_says_stopped():
    stale = load(case_named("resolution-expired-is-stale"))["items"][0]
    assert stale["enabled"]["enabled"] is True and stale["effective"]["state"] == "stale"
    # The `stopped` kind of an event is the host ending its own application of an item. A state of
    # a signal (state, from, to) is never one of these words.
    def states(node):
        if isinstance(node, dict):
            for k, v in node.items():
                if k in ("state", "from", "to") and isinstance(v, str):
                    yield v
                yield from states(v)
        elif isinstance(node, list):
            for v in node:
                yield from states(v)

    for case in VALID:
        assert not set(STOP_WORDS) & set(states(load(case))), case["id"]


def test_the_boundary_of_validity_is_exclusive():
    doc = load(case_named("resolution-boundary-is-stale"))
    eff = doc["items"][0]["effective"]
    assert eff["valid_until"] == doc["observed_at"] and eff["state"] == "stale"


def test_an_unreachable_daemon_is_unknown_and_never_false():
    doc = load(case_named("resolution-daemon-unreachable"))
    assert doc["daemon"] == "unreachable"
    assert doc["items"][0]["enabled"]["enabled"] is None


def test_a_host_lowers_and_never_raises():
    doc = load(case_named("resolution-clamped"))
    item = doc["items"][0]
    assert item["requested"]["validity_seconds"] == 7200
    assert item["allowed"]["granted"]["validity_seconds"] == 3600 and item["allowed"]["reason"] == "CLAMPED"


def test_a_resync_carries_the_resolution_and_a_change_chains_to_it():
    resync = load(case_named("event-resync"))
    follow = load(case_named("event-first-after-resync"))
    assert resync["snapshot"]["schema"] == "seif.perception-resolution.v1"
    assert follow["previous_counter"] == resync["counter"] and follow["counter"] == resync["counter"] + 1
    assert follow["daemon_instance"] == resync["daemon_instance"]


def test_a_heartbeat_is_never_an_event():
    for case in (c for c in VALID if c["format"] == "event"):
        for change in load(case)["changes"]:
            if change["kind"] == "state":
                assert change["from"] != change["to"], case["id"]


def test_the_perspective_vector_is_the_agent_of_corpus_060_with_a_resolution():
    base = json.loads((ROOT / "corpus/060-perspective/valid/agent-fresh.json").read_text(encoding="utf-8"))
    doc = load(case_named("perspective-with-perception"))
    perception = doc["perception"]
    assert perception["scope"] == {"workspace": base["situation"]["workspace"], "task": base["situation"]["task"]["cycle_id"]}
    # The signal that the item observes is the claim_renewal of the same document.
    eff = perception["items"][0]["effective"]
    sig = doc["signals"]["claim_renewal"]
    assert (eff["observed_at"], eff["valid_until"], eff["state"]) == (sig["observed_at"], sig["valid_until"], sig["state"])
    # Nothing else changed: the profile adds nothing to limits (but the capability it needs) or unknowns.
    assert doc["unknowns"] == base["unknowns"]
    assert doc["limits"]["denied"] == base["limits"]["denied"]
    assert doc["perception"] is not None and "perception" not in base


def test_the_digest_is_the_one_of_the_canonical_form():
    doc = load(VALID[0])
    assert digest(doc) == VALID[0]["digest"]
    assert jcs({"b": 1, "a": [True, None]}) == '{"a":[true,null],"b":1}'


def test_no_party_that_the_invalid_cases_name_is_in_a_valid_case():
    others = {o for c in INVALID for o in c.get("others", ())}
    assert others
    for case in (c for c in VALID if c["format"] == "event"):
        assert "Q13" not in event_rules(load(case), others), case["id"]


# --------------------------------------------------------------------------- the spec says what the code does


def test_spec_names_every_rule_and_every_enumeration():
    if not SPEC.is_file():
        pytest.skip("seif-protocol checkout unavailable")
    text = SPEC.read_text(encoding="utf-8")
    for n in range(1, 14):
        assert f"**Q{n} ·" in text, n
    resolution = json.loads((SCHEMA_ROOT / "resolution-v1.schema.json").read_text(encoding="utf-8"))
    defs = resolution["$defs"]
    denied = set(defs["Allowed"]["properties"]["reason"]["enum"]) - {"CLAMPED", None}
    enabled = set(defs["Enabled"]["properties"]["reason"]["enum"]) - {None}
    effective = set(defs["Effective"]["properties"]["reason"]["enum"]) - {None}
    for code in denied | enabled | effective | {"CLAMPED"}:
        assert f"`{code}`" in text, code
    for code in resolution["properties"]["reason"]["enum"]:
        if code:
            assert f"`{code}`" in text, code
    event = json.loads((SCHEMA_ROOT / "event-v1.schema.json").read_text(encoding="utf-8"))
    for kind in event["properties"]["kind"]["enum"] + event["properties"]["source"]["enum"]:
        if kind:
            assert f"`{kind}`" in text, kind
    for word in ("requests", "never authorizes", "SCOPE_OTHER_TASK", "stale", "resync"):
        assert word in text, word
    assert re.search(r"A profile requests\. It never authorizes\.", text)
