"""Candidate perspective contract: corpus 060 checked by an independent minimal implementation.

The corpus is outside the conformance baseline. The test needs no network. It
reads JSON with its own strict reader, validates the stable candidate schema of
seif-schema/schemas/perspective when that checkout sits next to this one (or via
SEIF_SCHEMA_DIR), checks compatibility with experiments/perspective during the
deprecation window, and implements the semantic rules P1 to P8 of
seif-protocol/spec/core/perspective.md from scratch. The source type vector is
checked with the helpers of the view contract test (tests/test_view_manifest.py):
its schema, its inert strings and the declaration of every output path in the
wire schema of the perspective.

Every invalid case lists the exact set of codes it must produce: P1 for the reading,
then SCHEMA when the schema refuses the file, otherwise the semantic rules it breaks.
"""

from __future__ import annotations

import json
import math
import os
import re
from datetime import datetime
from pathlib import Path

import pytest

# The helpers of the view contract. They are imported by name so that this module
# does not collect the tests of that one.
from tests.test_view_manifest import check_value as view_check_value
from tests.test_view_manifest import digest, jcs, path_declared, source_type_paths

ROOT = Path(__file__).resolve().parents[1]
CORPUS_DIR = ROOT / "corpus/060-perspective"
INDEX = json.loads((CORPUS_DIR / "index.json").read_text(encoding="utf-8"))
CASES = INDEX["cases"]
SEIF_SCHEMA_DIR = Path(os.environ.get("SEIF_SCHEMA_DIR") or str(ROOT.parent / "seif-schema"))
SEIF_PROTOCOL_DIR = Path(os.environ.get("SEIF_PROTOCOL_DIR") or str(ROOT.parent / "seif-protocol"))
SCHEMA_ROOT = SEIF_SCHEMA_DIR / "schemas/perspective"
LEGACY_SCHEMA_ROOT = SEIF_SCHEMA_DIR / "experiments/perspective"
LEGACY_GRAPH_ROOT = SEIF_SCHEMA_DIR / "experiments/environment-graph"
LEGACY_PERCEPTION_ROOT = SEIF_SCHEMA_DIR / "experiments/perception"
SPEC = SEIF_PROTOCOL_DIR / "spec/core/perspective.md"

MAX_SAFE = 2**53 - 1
SEMANTIC = tuple(f"P{n}" for n in range(1, 9))
SIGNALS = ("daemon_heartbeat", "session_presence", "claim_renewal", "activity_evidence")
VISUAL_KEYS = {
    "x", "y", "z", "radius", "angle", "orbit", "color", "colour", "size", "position",
    "left", "top", "right", "bottom", "width", "height", "point", "points",
}
STOP_WORDS = ("stopped", "dead", "idle", "failed", "finished", "completed", "terminated")


# --------------------------------------------------------------------------- P1: reading


def read(data: bytes):
    """The value and the findings of P1: a duplicate key, a number that is not an integer
    in the safe range, or a byte order mark."""
    findings: list[str] = []
    if data.startswith(b"\xef\xbb\xbf"):
        findings.append("byte order mark")
        data = data[3:]

    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                findings.append(f"duplicate key {key!r}")
            out[key] = value
        return out

    def integer(text):
        value = int(text)
        if abs(value) > MAX_SAFE:
            findings.append("integer outside the safe range")
        return value

    def fraction(text):
        findings.append(f"number that is not an integer {text}")
        return float(text)

    def constant(name):
        findings.append(f"non-finite number {name}")
        return 0

    value = json.loads(
        data.decode("utf-8"),
        object_pairs_hook=pairs,
        parse_int=integer,
        parse_float=fraction,
        parse_constant=constant,
    )
    return value, findings


# --------------------------------------------------------------------------- schema


class Schemas:
    def __init__(self, root_dir: Path = SCHEMA_ROOT, extra_dirs: tuple[Path, ...] = ()):
        import jsonschema
        from referencing import Registry, Resource

        if not root_dir.is_dir():
            pytest.skip(f"perspective schema directory unavailable: {root_dir}")
        for extra in extra_dirs:
            if not extra.is_dir():
                pytest.skip(f"perspective dependency directory unavailable: {extra}")
        files = sorted(root_dir.rglob("*.schema.json"))
        for extra in extra_dirs:
            files.extend(sorted(extra.glob("*.schema.json")))
        loaded = [json.loads(p.read_text(encoding="utf-8")) for p in files]
        registry = Registry().with_resources((s["$id"], Resource.from_contents(s)) for s in loaded)
        root = json.loads((root_dir / "perspective-v1.schema.json").read_text(encoding="utf-8"))
        self.root = root
        self.validator = jsonschema.Draft202012Validator(root, registry=registry)

    def valid(self, value) -> bool:
        return self.validator.is_valid(value)


_SCHEMAS: Schemas | None = None


def schemas() -> Schemas:
    global _SCHEMAS
    if _SCHEMAS is None:
        _SCHEMAS = Schemas()
    return _SCHEMAS


# --------------------------------------------------------------------------- P2 to P8


def when(text: str) -> datetime:
    assert text.endswith("Z"), text
    return datetime.fromisoformat(text[:-1] + "+00:00")


def strip_times(value):
    if isinstance(value, dict):
        return {
            k: strip_times(v) for k, v in value.items() if k not in ("observed_at", "valid_until")
        }
    if isinstance(value, list):
        return [strip_times(v) for v in value]
    return value


def revision_of(doc) -> str:
    return digest(strip_times({k: v for k, v in doc.items() if k != "revision"}))


def lookup(doc, path: str):
    """(found, value) of a dotted path in the notation of the unknowns."""
    node = doc
    for segment in path.split("."):
        if not isinstance(node, dict) or segment not in node:
            return False, None
        node = node[segment]
    return True, node


def missing(value) -> bool:
    """A value that an entry of unknowns may point at: null, an empty list, the state unknown,
    or an object of nothing but missing values."""
    if value is None:
        return True
    if isinstance(value, str):
        return value == "unknown"
    if isinstance(value, list):
        return not value
    if isinstance(value, dict):
        if value.get("state") == "unknown":
            return True
        return bool(value) and all(missing(v) for v in value.values())
    return False


DENIED_PAIRS = {
    "SURFACE_READ_ONLY": "surface",
    "CHECKOUT_HELD_BY_OTHER": "checkout-lease",
    "PATHS_CLAIMED_BY_OTHERS": "claim",
}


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


def semantic_rules(doc, others=()) -> set[str]:
    out: set[str] = set()
    now = when(doc["observed_at"])

    # P2 · signals
    for signal in doc["signals"].values():
        state = signal["state"]
        if state in ("fresh", "stale"):
            needed = ("observed_at", "valid_until", "source", "validity_from")
            if any(signal[k] is None for k in needed):
                out.add("P2")
                continue
            observed, until = when(signal["observed_at"]), when(signal["valid_until"])
            if state == "fresh" and not (observed <= now < until):
                out.add("P2")
            if state == "stale" and not now >= until:
                out.add("P2")
        elif state == "unknown":
            if signal["valid_until"] is not None:
                out.add("P2")
        else:
            out.add("P2")

    # P3 · unknowns are explicit, both ways
    listed = {u["field"] for u in doc["unknowns"]}
    required = {f"signals.{n}" for n, s in doc["signals"].items() if s["state"] == "unknown"}
    if doc["context"]["state"] == "unknown":
        required.add("context")
    for path in ("subject.executor_id", "subject.session_id", "situation.workspace"):
        if lookup(doc, path)[1] is None:
            required.add(path)
    if not required <= listed:
        out.add("P3")
    for field in listed:
        found, value = lookup(doc, field)
        if not found or not missing(value):
            out.add("P3")

    # P4 · authority has no spatial source
    for entry in doc["limits"]["denied"]:
        if DENIED_PAIRS.get(entry["code"]) != entry["source"]:
            out.add("P4")
        if (entry["code"] == "PATHS_CLAIMED_BY_OTHERS") != ("count" in entry):
            out.add("P4")

    # P5 · order
    caps = [c["id"].encode() for c in doc["limits"]["capabilities"]]
    codes = [d["code"].encode() for d in doc["limits"]["denied"]]
    pairs = [(u["field"].encode(), u["code"].encode()) for u in doc["unknowns"]]
    if caps != sorted(set(caps)) or codes != sorted(set(codes)) or pairs != sorted(set(pairs)):
        out.add("P5")

    # P6 · revision
    if doc["revision"] != revision_of(doc):
        out.add("P6")

    # P7 · subject and surface
    subject, origin = doc["subject"], doc["origin"]
    browser = subject["kind"] == "workstation-session"
    if (origin["channel"] == "workstation") != browser:
        out.add("P7")
    if browser:
        denied = {d["code"] for d in doc["limits"]["denied"]}
        if (
            subject["assurance"] != "listener-issued"
            or subject["executor_id"] is not None
            or doc["limits"]["access"] != "read-only"
            or doc["situation"]["workspace"] is not None
            or "SURFACE_READ_ONLY" not in denied
        ):
            out.add("P7")
    elif (subject["executor_id"] is not None) != (subject["assurance"] == "declared") or (
        subject["executor_id"] is None and subject["assurance"] != "none"
    ):
        out.add("P7")

    # P8 · no other party
    texts = list(strings_of(doc))
    if any(o and o in t for o in others for t in texts):
        out.add("P8")
    return out


def check_value(doc, others=()) -> set[str]:
    if not schemas().valid(doc):
        return {"SCHEMA"}
    return semantic_rules(doc, others)


def check_case(case) -> set[str]:
    path = CORPUS_DIR / case["path"]
    value, findings = read(path.read_bytes())
    codes = {"P1"} if findings else set()
    return codes | check_value(value, case.get("others", ()))


# --------------------------------------------------------------------------- tests

DOCUMENTS = [c for c in CASES if c.get("format", "perspective") == "perspective"]
VALID = [c for c in DOCUMENTS if c["valid"]]
INVALID = [c for c in DOCUMENTS if not c["valid"]]


def load_lenient(case):
    value, _ = read((CORPUS_DIR / case["path"]).read_bytes())
    return value


def load(case):
    value, findings = read((CORPUS_DIR / case["path"]).read_bytes())
    assert not findings, findings
    return value


def test_corpus_metadata():
    assert INDEX["protocol"] == "SEIF-PERSPECTIVE-v1"
    assert INDEX["status"] == "candidate"
    assert INDEX["outside_conformance_baseline"] is True
    assert INDEX["license"] == "CC0-1.0"
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))


def test_every_file_of_the_corpus_is_a_case():
    on_disk = {
        str(p.relative_to(CORPUS_DIR))
        for p in CORPUS_DIR.rglob("*.json")
        if p.name != "index.json"
    }
    assert on_disk == {c["path"] for c in CASES}


def test_every_rule_has_an_invalid_case():
    """P4 is enforced by the closed sets and the pairing of the schema, so its cases are SCHEMA
    cases (test_p4_is_what_the_schema_enforces); every other rule has a case of its own."""
    covered = set().union(*(set(c["rules"]) for c in INVALID))
    assert covered >= (set(SEMANTIC) - {"P4"}) | {"SCHEMA"}, ((set(SEMANTIC) - {"P4"}) | {"SCHEMA"}) - covered


P4_CASES = (
    "authority-from-layout",
    "authority-from-attribute-space",
    "denied-code-with-the-wrong-source",
    "claims-limit-without-count",
)


@pytest.mark.parametrize("case_id", P4_CASES)
def test_p4_is_what_the_schema_enforces(case_id):
    """The schema refuses these. A validator that does not run the schema applies P4 itself."""
    case = next(c for c in INVALID if c["id"] == case_id)
    assert case["rules"] == ["SCHEMA"]
    assert "P4" in semantic_rules(load_lenient(case))


@pytest.mark.parametrize("case", VALID, ids=lambda c: c["id"])
def test_valid_case(case):
    value, findings = read((CORPUS_DIR / case["path"]).read_bytes())
    assert not findings
    assert check_value(value) == set()
    assert case["digest"] == digest(value)
    assert schemas().valid(value)


@pytest.mark.parametrize("case", INVALID, ids=lambda c: c["id"])
def test_invalid_case(case):
    assert check_case(case) == set(case["rules"]), case["note"]


@pytest.mark.parametrize("case", [c for c in INVALID if c["rules"] != ["SCHEMA"]], ids=lambda c: c["id"])
def test_a_case_with_a_p_code_passes_the_schema(case):
    value, _ = read((CORPUS_DIR / case["path"]).read_bytes())
    assert schemas().valid(value)


@pytest.mark.parametrize("case", [c for c in INVALID if c["rules"] == ["SCHEMA"]], ids=lambda c: c["id"])
def test_a_schema_case_breaks_one_property_only(case):
    """The semantic rules would pass, so the schema is what refuses it. A mutation that breaks
    two things at once would hide which one the schema catches."""
    value, findings = read((CORPUS_DIR / case["path"]).read_bytes())
    assert not findings
    assert not schemas().valid(value)


def test_the_revision_follows_the_state_and_not_the_clock():
    fresh = load(next(c for c in VALID if c["id"] == "agent-fresh"))
    later = json.loads(json.dumps(fresh))
    later["observed_at"] = "2026-12-05T12:00:20Z"
    for signal in later["signals"].values():
        if signal["observed_at"]:
            signal["observed_at"] = "2026-12-05T12:00:10Z"
    assert revision_of(later) == fresh["revision"]
    stale = load(next(c for c in VALID if c["id"] == "agent-expired-signals"))
    assert stale["revision"] != fresh["revision"]


def test_the_boundary_of_validity_is_exclusive():
    mixed = load(next(c for c in VALID if c["id"] == "agent-claims-mixed"))
    signal = mixed["signals"]["claim_renewal"]
    assert signal["valid_until"] == mixed["observed_at"] and signal["state"] == "stale"


def test_no_valid_case_has_a_word_for_stopped_or_a_visual_key():
    for case in VALID:
        doc = load(case)
        text = json.dumps(doc).lower()
        for word in STOP_WORDS:
            assert f'"{word}"' not in text and f" {word} " not in text, (case["id"], word)

        def keys(node):
            if isinstance(node, dict):
                for k, v in node.items():
                    yield k
                    yield from keys(v)
            elif isinstance(node, list):
                for v in node:
                    yield from keys(v)

        assert not VISUAL_KEYS & set(keys(doc)), case["id"]


def test_layout_and_attribute_space_are_references_in_every_valid_case():
    for case in VALID:
        spaces = load(case)["spaces"]
        assert set(spaces["layout"]) == {"ref"} and set(spaces["attributes"]) == {"ref"}
        for ref, prefix in ((spaces["layout"]["ref"], "view:"), (spaces["attributes"]["ref"], "field:")):
            assert ref is None or ref.startswith(prefix)
        coord = spaces["membership"]["coord"]
        assert coord is None or set(coord) == {"path", "key", "digest", "anchored"}
        if coord:
            assert coord["digest"] == digest(coord["path"])


def test_no_party_that_the_invalid_cases_name_is_in_a_valid_case():
    others = {o for c in INVALID for o in c.get("others", ())}
    assert others
    for case in VALID:
        assert not semantic_rules(load(case), others) & {"P8"}, case["id"]


def test_the_browser_case_reads_no_agent():
    case = load(next(c for c in VALID if c["id"] == "workstation-session"))
    assert case["subject"]["kind"] == "workstation-session"
    assert case["subject"]["executor_id"] is None and case["origin"]["channel"] == "workstation"
    assert case["limits"]["access"] == "read-only"
    assert case["signals"]["claim_renewal"]["state"] == "unknown"


def test_a_context_without_a_trace_is_never_reconstructed():
    for case in VALID:
        ctx = load(case)["context"]
        if ctx["state"] == "unknown":
            assert ctx["trace"] is None and ctx["delivered"] == [] and ctx["delivered_at"] is None
        else:
            assert ctx["trace"] and ctx["delivered_at"]


def test_the_digest_is_the_one_of_the_canonical_form():
    doc = load(VALID[0])
    assert digest(doc) == VALID[0]["digest"]
    assert jcs({"b": 1, "a": [True, None]}) == '{"a":[true,null],"b":1}'


def test_fractions_and_big_integers_are_refused_by_the_reader():
    assert read(b'{"a": 1.0}')[1]
    assert read(b'{"a": 9007199254740993}')[1]
    assert read(b'{"a": 1, "a": 2}')[1]
    assert read(b'\xef\xbb\xbf{"a": 1}')[1]
    assert not read(b'{"a": [1, 2, {"b": null}]}')[1]
    assert not math.isnan(0)


# --------------------------------------------------------------------------- source type


SOURCE_TYPES = [c for c in CASES if c.get("format") == "source-type"]


def test_there_is_one_source_type_case():
    assert [c["id"] for c in SOURCE_TYPES] == ["source-type-perspective"]


@pytest.mark.parametrize("case", SOURCE_TYPES, ids=lambda c: c["id"])
def test_source_type_follows_the_view_contract(case):
    st = load(case)
    assert view_check_value("source-type", st, None) == set()
    assert case["digest"] == digest(st)
    assert st["id"] == st["response"]["format"] == st["response"]["registry"] == "seif.perspective.v1"
    assert set(st["outputs"]) == {"subject", "situation", "signals", "limits"}
    assert all(o["shape"] == "record" for o in st["outputs"].values())
    assert st["operations"] == [] and "dynamic_operations" not in st
    assert st["params"]["properties"] == {} and st["params"]["additionalProperties"] is False
    assert st["producer"] == {"name": "seif-cli", "adapter": "http-json"}
    assert st["freshness"]["observed_at"] == {"from": "response", "field": "observed_at"}


@pytest.mark.parametrize("case", SOURCE_TYPES, ids=lambda c: c["id"])
def test_source_type_paths_are_declared_in_the_wire_schema(case):
    st = load(case)
    registry = json.loads((SCHEMA_ROOT / "registry.json").read_text(encoding="utf-8"))
    wire = json.loads(
        (SCHEMA_ROOT / registry["wire_schemas"][st["response"]["registry"]]).read_text(encoding="utf-8")
    )

    def loader(name):
        return json.loads((SCHEMA_ROOT / name).read_text(encoding="utf-8"))

    for field_path in source_type_paths(st):
        assert path_declared(wire, field_path, loader), field_path
        assert not path_declared(wire, field_path + ".notdeclared", loader), field_path
    # The fields that name the roles of a record are declared below the output path.
    for output in st["outputs"].values():
        for field in output.get("fields", {}).values():
            assert path_declared(wire, f"{output['path']}.{field}", loader), (output["path"], field)


def test_source_type_epistemic_matches_the_sections():
    st = load(SOURCE_TYPES[0])
    assert st["outputs"]["limits"]["epistemic"]["default"] == "DERIVED"
    assert st["outputs"]["signals"]["epistemic"]["default"] == "OBSERVED"


# --------------------------------------------------------------------------- the spec says what the code does


def test_spec_names_every_rule_and_every_unknown_code():
    if not SPEC.is_file():
        pytest.skip("seif-protocol checkout unavailable")
    text = SPEC.read_text(encoding="utf-8")
    for code in SEMANTIC:
        assert f"**{code} ·" in text, code
    section = text[text.index("## 10."): text.index("## 11.")]
    spec_codes = set(re.findall(r"^\| `([A-Z_]+)` \|", section, re.M))
    schema = json.loads((SCHEMA_ROOT / "common.schema.json").read_text(encoding="utf-8"))
    assert spec_codes == set(schema["$defs"]["UnknownCode"]["enum"])
    for state in ("fresh", "stale", "unknown"):
        assert f"`{state}`" in text
    for word in ("workstation-session", "listener-issued", "SURFACE_READ_ONLY", "daemon-config"):
        assert word in text


def test_legacy_experiments_perspective_agrees_with_stable_corpus_060():
    stable = schemas()
    legacy = Schemas(LEGACY_SCHEMA_ROOT, (LEGACY_GRAPH_ROOT, LEGACY_PERCEPTION_ROOT))
    for case in CASES:
        if case.get("format") == "source-type":
            continue
        raw = (CORPUS_DIR / case["path"]).read_bytes()
        value, _ = read(raw)
        assert legacy.valid(value) == stable.valid(value), case["id"]
