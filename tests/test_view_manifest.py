"""Candidate view contract: corpus 059 checked by an independent minimal implementation.

The corpus is outside the conformance baseline. The test needs no network. It
reads JSON and YAML with its own strict readers (YAML is resolved by the YAML
1.2 core schema from the composed node tree, not by PyYAML's 1.1 resolvers),
validates the candidate schemas of seif-schema/experiments/view when that
checkout sits next to this one, and implements the semantic rules R1 to R25 of
seif-protocol/spec/core/view-manifest.md from scratch.

Trust (R24): the source types of a context are the player's trusted registry, installed by
the operator and pinned by digest. A source type that a package bundles is a proposal: it
is used only to check that the package is coherent, never to resolve a panel or an
operation.

Registry (R25): the registry is keyed by id. Loading one with two entries for an id, or with
an entry that does not match its definition, refuses it as a whole; an install of an id
already present is refused whatever its version; only an explicit reinstall that names the
digest it replaces swaps an entry.

Every invalid case lists the exact set of codes it must produce: SCHEMA when
the schema refuses it, otherwise the semantic rules it breaks. A case marked
with R codes must pass the schema.
"""

from __future__ import annotations

import copy
import hashlib
import json
import math
import re
import time
from datetime import datetime
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[1]
CORPUS_DIR = ROOT / "corpus/059-view-manifest"
INDEX = json.loads((CORPUS_DIR / "index.json").read_text(encoding="utf-8"))
CASES = INDEX["cases"]
SCHEMA_ROOT = ROOT.parent / "seif-schema/experiments/view"
SPEC = ROOT.parent / "seif-protocol/spec/core/view-manifest.md"

MAX_BYTES = 262144
MAX_APP_BYTES = 1048576
MAX_DEPTH = 16
MAX_SAFE = 2**53 - 1
COLUMNS = 24
CORE = (
    "text",
    "metric",
    "status",
    "progress",
    "table",
    "timeseries",
    "timeline",
    "event-log",
    "resource-graph",
    "resource-tree",
    "inspector",
    "review-queue",
    "evidence-viewer",
    "operation-launcher",
)
FORMATS = {
    "view": "seif.view.v1",
    "components": "seif.view-components.v1",
    "source-type": "seif.view-source-type.v1",
    "app": "seif.view-app.v1",
}
SCHEMA_FILES = {
    "common": "common.schema.json",
    "view": "view-v1.schema.json",
    "components": "view-components-v1.schema.json",
    "source-type": "view-source-type-v1.schema.json",
    "app": "view-app-v1.schema.json",
}
REFUSAL_RULES = {f"R{n}" for n in (*range(1, 16), 21, 22, 23, 25)}
RUNTIME_RULES = {"R16", "R17", "R18", "R19", "R20", "R24"}
EFFECTS = {"read", "write_local", "write_remote", "account", "unknown"}
PANEL_REASONS = {
    "COMPONENT_UNKNOWN",
    "COMPONENT_VERSION",
    "SOURCE_TYPE_UNKNOWN",
    "SOURCE_TYPE_MISMATCH",
}
OPERATION_REASONS = {
    "SOURCE_TYPE_UNKNOWN",
    "SOURCE_TYPE_MISMATCH",
    "SOURCE_UNSUPPORTED",
    "OPERATION_UNKNOWN",
    "EFFECT_NOT_CURATED",
    "GATE_MISSING",
    "WRITE_NOT_ENABLED",
}


# --------------------------------------------------------------------------- R1: reading


class Reading:
    """Value read leniently plus the R1 findings, so the schema can still be checked."""

    def __init__(self):
        self.findings: list[str] = []

    def bad(self, why: str):
        self.findings.append(why)


FORBIDDEN_KEYS = {"on", "off", "yes", "no", "y", "n"}


def _check_number(reading: Reading, value, literal: str):
    if isinstance(value, float):
        if not math.isfinite(value):
            reading.bad(f"non-finite number {literal}")
        elif value == 0.0 and re.search(r"[1-9]", literal.split("e")[0].split("E")[0]):
            reading.bad(f"number underflows to zero {literal}")
        elif abs(value) > MAX_SAFE:
            reading.bad(f"number outside the interoperable range {literal}")
    elif abs(value) > MAX_SAFE:
        reading.bad(f"integer outside +-(2^53-1) {literal}")
    return value


def read_json(data: bytes):
    reading = Reading()
    if data.startswith(b"\xef\xbb\xbf"):
        reading.bad("byte order mark")
        data = data[3:]
    text = data.decode("utf-8")

    def pairs(items):
        out = {}
        for key, value in items:
            if key in out:
                reading.bad(f"duplicate key {key!r}")
            out[key] = value
        return out

    def constant(name):
        reading.bad(f"non-finite number {name}")
        return 0

    value = json.loads(
        text,
        object_pairs_hook=pairs,
        parse_int=lambda s: _check_number(reading, int(s), s),
        parse_float=lambda s: _check_number(reading, float(s), s),
        parse_constant=constant,
    )
    return value, reading


_Y_NULL = re.compile(r"^(null|Null|NULL|~|)$")
_Y_BOOL = re.compile(r"^(true|True|TRUE|false|False|FALSE)$")
_Y_INT = re.compile(r"^[-+]?[0-9]+$")
_Y_OCT = re.compile(r"^0o[0-7]+$")
_Y_HEX = re.compile(r"^0x[0-9a-fA-F]+$")
_Y_FLOAT = re.compile(r"^[-+]?(\.[0-9]+|[0-9]+(\.[0-9]*)?)([eE][-+]?[0-9]+)?$")
_Y_SPECIAL = re.compile(r"^([-+]?\.(inf|Inf|INF)|\.(nan|NaN|NAN))$")


def _yaml_scalar(reading: Reading, node: yaml.ScalarNode):
    text = node.value
    if node.style is not None and node.style != "":  # quoted or block scalar
        return text
    if _Y_NULL.match(text):
        return None
    if _Y_BOOL.match(text):
        return text.lower() == "true"
    if _Y_INT.match(text):
        return _check_number(reading, int(text), text)
    if _Y_OCT.match(text):
        return _check_number(reading, int(text, 0), text)
    if _Y_HEX.match(text):
        return _check_number(reading, int(text, 0), text)
    if _Y_FLOAT.match(text):
        return _check_number(reading, float(text), text)
    if _Y_SPECIAL.match(text):
        reading.bad(f"non-finite number {text}")
        return 0
    return text


def _yaml_build(reading: Reading, node):
    if isinstance(node, yaml.ScalarNode):
        return _yaml_scalar(reading, node)
    if isinstance(node, yaml.SequenceNode):
        return [_yaml_build(reading, item) for item in node.value]
    out = {}
    for key_node, value_node in node.value:
        if not isinstance(key_node, yaml.ScalarNode):
            reading.bad("non-scalar key")
            continue
        key = _yaml_scalar(reading, key_node)
        if not isinstance(key, str):
            reading.bad(f"non-string key {key_node.value!r}")
            key = key_node.value
        if key == "<<":
            reading.bad("merge key")
        if key in out:
            reading.bad(f"duplicate key {key!r}")
        out[key] = _yaml_build(reading, value_node)
    return out


def read_yaml(data: bytes):
    reading = Reading()
    if data.startswith(b"\xef\xbb\xbf"):
        reading.bad("byte order mark")
        data = data[3:]
    text = data.decode("utf-8")
    documents = 0
    for event in yaml.parse(text, Loader=yaml.SafeLoader):
        if isinstance(event, yaml.DocumentStartEvent):
            documents += 1
        if isinstance(event, yaml.AliasEvent):
            reading.bad("alias")
        if getattr(event, "anchor", None) is not None:
            reading.bad("anchor")
        tag = getattr(event, "tag", None)
        implicit = getattr(event, "implicit", True)
        explicit = (
            (not implicit[0] and not implicit[1]) if isinstance(implicit, tuple) else not implicit
        )
        if tag is not None and explicit:
            reading.bad(f"tag {tag}")
    if documents != 1:
        reading.bad("not exactly one document")
    node = yaml.compose(text, Loader=yaml.SafeLoader) if documents == 1 else None
    value = _yaml_build(reading, node) if node is not None else None
    return value, reading


def forbidden_keys(value, reading: Reading):
    if isinstance(value, dict):
        for key, item in value.items():
            if isinstance(key, str) and key.lower() in FORBIDDEN_KEYS:
                reading.bad(f"forbidden key {key!r}")
            forbidden_keys(item, reading)
    elif isinstance(value, list):
        for item in value:
            forbidden_keys(item, reading)


def parse_document(path: Path, data: bytes):
    reader = read_yaml if path.suffix in (".yaml", ".yml") else read_json
    value, reading = reader(data)
    forbidden_keys(value, reading)
    return data, value, reading


def read_document(path: Path):
    return parse_document(path, path.read_bytes())


# --------------------------------------------------------------------------- R19: digest (JCS)


def _es_number(x: float) -> str:
    if x == 0:
        return "0"
    if x < 0:
        return "-" + _es_number(-x)
    if x.is_integer() and x < 1e21:
        return str(int(x))
    text = repr(x)
    mantissa, _, exponent = text.partition("e")
    whole, _, frac = mantissa.partition(".")
    raw = whole + frac
    lead = len(raw) - len(raw.lstrip("0"))
    digits = raw.strip("0")
    n = len(whole) + int(exponent or 0) - lead
    k = len(digits)
    if k <= n <= 21:
        return digits + "0" * (n - k)
    if 0 < n <= 21:
        return digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return "0." + "0" * (-n) + digits
    exp = n - 1
    head = digits[0] + ("." + digits[1:] if k > 1 else "")
    return f"{head}e{'+' if exp >= 0 else '-'}{abs(exp)}"


def jcs(value) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return _es_number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, list):
        return "[" + ",".join(jcs(v) for v in value) + "]"
    keys = sorted(value, key=lambda k: k.encode("utf-16-be"))
    return (
        "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + jcs(value[k]) for k in keys) + "}"
    )


def digest(value) -> str:
    return "sha256:" + hashlib.sha256(jcs(value).encode("utf-8")).hexdigest()


# --------------------------------------------------------------------------- R3, R7: whole-document rules


def depth(value) -> int:
    if isinstance(value, dict):
        return 1 + max((depth(v) for v in value.values()), default=0)
    if isinstance(value, list):
        return 1 + max((depth(v) for v in value), default=0)
    return 0


# The lexical checks of R7 are the normative patterns of the spec (section 9, R7): each one is
# anchored at the start of a token (`^`, a separator, or a line start), so every one is
# evaluated in time linear in the length of the string, also by a backtracking engine. An
# unanchored `[A-Za-z][A-Za-z0-9+.-]*://` is quadratic: 80 000 characters take about 10 s.
URL = re.compile(r"(^|[^A-Za-z0-9+.-])[A-Za-z][A-Za-z0-9+.-]*://")
SCHEME = re.compile(r"(^|[^A-Za-z0-9+.-])(javascript|vbscript|data|file|blob):", re.IGNORECASE)
ROOT_START = re.compile(r"^\s*[/\\~]")
DRIVE = re.compile(r"^\s*[A-Za-z]:[\\/]")
EMBEDDED_PATH = re.compile(
    r"(^|[^A-Za-z0-9_.~-])(/Users/|/home/|/root/|/etc/|/var/|/tmp/|/private/|/Volumes/|/opt/|/usr/|[A-Za-z]:\\)"
)
# `\n?\Z` is the spec's `\n?$` with `$` meaning the end of the string.
DOT_SEGMENT = re.compile(r"(^|[/\\])\.\.([/\\]|\n?\Z)")
# Shell operators. `|` is also regular-expression alternation (see REGEX_OPERATORS).
SHELL_OPERATORS = (";", "|", "&&", "`", "$(", "${", ">", "<(")
REGEX_OPERATORS = tuple(op for op in SHELL_OPERATORS if op != "|")
SHEBANG = re.compile(r"^[ \t]*#!", re.MULTILINE)
# A word that can name a program, then an argument that starts with `-` and a letter.
OPTION_AFTER_PROGRAM = re.compile(r"(^|\s)[A-Za-z][A-Za-z0-9_.+-]*[ \t]+--?[A-Za-z]")
PROGRAMS = (
    "sh", "bash", "zsh", "fish", "dash", "ksh", "csh", "tcsh", "cmd", "powershell", "pwsh",
    "node", "deno", "bun", "python", "python3", "perl", "ruby", "php", "lua", "osascript",
    "npx", "npm", "pnpm", "yarn", "pip", "pip3", "uv", "docker", "kubectl",
    "curl", "wget", "nc", "ncat", "ssh", "scp", "rm", "dd", "sudo", "su", "chmod", "chown",
    "kill", "xargs", "eval", "exec",
)  # fmt: skip
PROGRAM_LINE = re.compile(
    r"^[ \t]*(" + "|".join(PROGRAMS) + r")[ \t]+\S", re.MULTILINE | re.IGNORECASE
)
MARKUP = re.compile(r"<[A-Za-z!/?]")
CREDENTIAL_KEY = re.compile(
    r"^(token|access_token|refresh_token|id_token|api_key|apikey|password|passwd|secret|client_secret|"
    r"authorization|cookie|credential|credentials|private_key|bearer|session)$|"
    r"_(token|secret|password|api_key|apikey)$"
)


def looks_like_command(text: str, regex: bool = False) -> bool:
    operators = REGEX_OPERATORS if regex else SHELL_OPERATORS
    if any(op in text for op in operators):
        return True
    return bool(
        SHEBANG.search(text) or OPTION_AFTER_PROGRAM.search(text) or PROGRAM_LINE.search(text)
    )


def unsafe_string(text: str, regex: bool = False) -> bool:
    """R7 for one string. regex: the string is a `pattern` (or patternProperties key) of an
    embedded schema, where `|` is alternation; every other check applies."""
    if any((ord(c) < 0x20 and c != "\n") or ord(c) == 0x7F for c in text):
        return True
    if URL.search(text) or SCHEME.search(text):
        return True
    if ROOT_START.search(text) or DRIVE.search(text):
        return True
    if EMBEDDED_PATH.search(text) or DOT_SEGMENT.search(text):
        return True
    if looks_like_command(text, regex):
        return True
    return bool(MARKUP.search(text))


def schema_roots(fmt: str, doc) -> list:
    """The embedded JSON Schemas of a file: where `pattern` holds a regular expression."""
    if not isinstance(doc, dict):
        return []
    if fmt == "components":
        return [c.get("options") for c in doc.get("components", [])] + [
            e.get("schema") for e in doc.get("extensions", [])
        ]
    if fmt == "source-type":
        return [doc.get("params"), (doc.get("response") or {}).get("schema")]
    return []


def inert(value, fmt: str = "view") -> bool:
    """R7: no string or key is an address, a path, a command or markup; no credential key."""
    roots = {id(r) for r in schema_roots(fmt, value) if isinstance(r, dict)}

    def walk(node, in_schema: bool) -> bool:
        if isinstance(node, str):
            return not unsafe_string(node)
        if isinstance(node, list):
            return all(walk(v, in_schema) for v in node)
        if isinstance(node, dict):
            in_schema = in_schema or id(node) in roots
            for key, item in node.items():
                if unsafe_string(key) or CREDENTIAL_KEY.search(key.lower().replace("-", "_")):
                    return False
                if in_schema and key == "pattern" and isinstance(item, str):
                    if unsafe_string(item, regex=True):
                        return False
                    continue
                if in_schema and key == "patternProperties" and isinstance(item, dict):
                    for pattern, sub in item.items():
                        if unsafe_string(pattern, regex=True) or not walk(sub, True):
                            return False
                    continue
                if not walk(item, in_schema):
                    return False
        return True

    return walk(value, False)


# --------------------------------------------------------------------------- helpers


def semver(text: str) -> tuple[int, int, int]:
    major, minor, patch = (int(p) for p in text.split("."))
    return major, minor, patch


def satisfies(available: str, required: str) -> bool:
    a, r = semver(available), semver(required)
    return a[0] == r[0] and a >= r


def jsonschema_mod():
    return pytest.importorskip("jsonschema")


def embedded_valid(schema) -> bool:
    """R21/R22: an embedded schema is valid 2020-12 and refers only to itself."""
    js = jsonschema_mod()
    try:
        js.Draft202012Validator.check_schema(schema)
    except js.exceptions.SchemaError:
        return False

    def local_refs(node):
        if isinstance(node, dict):
            for key, item in node.items():
                if key in ("$ref", "$dynamicRef") and not (
                    isinstance(item, str) and item.startswith("#")
                ):
                    return False
                if not local_refs(item):
                    return False
        elif isinstance(node, list):
            return all(local_refs(i) for i in node)
        return True

    return local_refs(schema)


def instance_valid(schema, instance) -> bool:
    js = jsonschema_mod()
    return js.Draft202012Validator(schema).is_valid(instance)


def _pointer(root, ref: str):
    """A local `$ref` (`#` or `#/a/b`) resolved against the root of its schema."""
    node = root
    for part in ref[1:].split("/")[1:] if ref != "#" else []:
        part = part.replace("~1", "/").replace("~0", "~")
        if isinstance(node, dict) and part in node:
            node = node[part]
        elif isinstance(node, list) and part.isdigit() and int(part) < len(node):
            node = node[int(part)]
        else:
            return None
    return node


def _candidates(node, root, load, seen=None):
    """Schemas a field name is looked up in: the node itself, what its `$ref` and the branches
    of allOf/anyOf/oneOf point to, and the `items` of an array (a segment after an array
    applies to its items). `load` resolves a non-local `$ref` (registry schemas only)."""
    seen = set() if seen is None else seen
    if not isinstance(node, dict) or (id(node), id(root)) in seen:
        return []
    seen.add((id(node), id(root)))
    out = [(node, root)]
    ref = node.get("$ref")
    if isinstance(ref, str):
        if ref.startswith("#"):
            target, target_root = _pointer(root, ref), root
        else:
            target_root = load(ref.split("#")[0]) if load else None
            target = (
                _pointer(target_root, "#" + ref.split("#", 1)[1]) if "#" in ref else target_root
            )
        out += _candidates(target, target_root, load, seen)
    for key in ("allOf", "anyOf", "oneOf"):
        for branch in node.get(key, []):
            out += _candidates(branch, root, load, seen)
    if isinstance(node.get("items"), dict):
        out += _candidates(node["items"], root, load, seen)
    return out


def path_declared(schema, path: str | None, load=None) -> bool:
    """R22: every segment of a field path is a key of `properties` in the response schema.

    Starting at the root, a segment is declared when one candidate schema of the current
    node (see _candidates) lists it in `properties`; the property's schema is the next node.
    A name that only additionalProperties or patternProperties would accept is not declared.
    """
    if path is None:
        return True
    nodes = [(schema, schema)]
    for segment in path.split("."):
        following = []
        for node, root in nodes:
            for candidate, croot in _candidates(node, root, load):
                props = candidate.get("properties")
                if isinstance(props, dict) and segment in props:
                    following.append((props[segment], croot))
        if not following:
            return False
        nodes = following
    return True


def source_type_paths(doc) -> list[str]:
    """Paths into the response: outputs, dynamic operations and observed_at fields."""
    paths = [o["path"] for o in doc["outputs"].values() if "path" in o]
    if "dynamic_operations" in doc:
        paths.append(doc["dynamic_operations"]["path"])
    for fresh in [doc["freshness"], *(o.get("freshness") for o in doc["outputs"].values())]:
        if fresh and fresh["observed_at"]["from"] == "response":
            paths.append(fresh["observed_at"]["field"])
    return paths


class Context:
    """A player: its component catalog and the source types of a given context.

    For a view on its own, and for the resolution (R16, R17, R24) of every view, the source
    types are the player's trusted registry: definitions the operator installed, by digest.
    Only the validation of the views of a package (R23) uses the definitions that the
    package's requirements pin, which may include proposals.
    """

    def __init__(self, catalog, source_types):
        self.catalog = catalog
        self.components = {c["type"]: c for c in catalog["components"]}
        self.extensions = {e["ns"]: e for e in catalog.get("extensions", [])}
        ids = [st["id"] for st in source_types]
        if len(ids) != len(set(ids)):
            # R25: never pick one of two definitions with the same id.
            raise ValueError("R25: two source types with one id")
        self.source_types = {st["id"]: st for st in source_types}

    def component(self, panel):
        """The catalog component that can render the panel, or None."""
        comp = self.components.get(panel["component"])
        if comp is None or not satisfies(comp["version"], panel["version"]):
            return None
        return comp


# --------------------------------------------------------------------------- semantic rules per format


def view_rules(doc, ctx: Context) -> set[str]:
    out: set[str] = set()
    views = doc["views"]
    panels = doc["panels"]
    sources = doc.get("sources", {})
    operations = doc.get("operations", [])
    variables = doc.get("variables", [])
    interactions = doc.get("interactions", [])
    perspectives = doc.get("perspectives", [])
    panel_by = {p["id"]: p for p in panels}
    view_ids = {v["id"] for v in views}
    op_by = {o["id"]: o for o in operations}
    var_by = {v["id"]: v for v in variables}

    # R4: identifiers unique per scope.
    for group in (views, panels, operations, variables, interactions, perspectives):
        ids = [item["id"] for item in group]
        if len(ids) != len(set(ids)):
            out.add("R4")
    for view in views:
        for part in ("tabs", "regions"):
            ids = [item["id"] for item in view["layout"].get(part, [])]
            if len(ids) != len(set(ids)):
                out.add("R4")

    # R5: referential integrity.
    def var_refs(value):
        if isinstance(value, dict) and set(value) == {"var"}:
            yield value["var"]
        elif isinstance(value, list):
            for item in value:
                yield from var_refs(item)

    placed = set()
    for perspective in perspectives:
        if not set(perspective["views"]) <= view_ids:
            out.add("R5")
    for view in views:
        layout = view["layout"]
        tabs = {t["id"] for t in layout.get("tabs", [])}
        regions = {r["id"] for r in layout.get("regions", [])}
        for item in layout["items"]:
            placed.add(item["panel"])
            if item["panel"] not in panel_by:
                out.add("R5")
            if "tab" in item and item["tab"] not in tabs:
                out.add("R5")
            if "region" in item and item["region"] not in regions:
                out.add("R5")
    for panel in panels:
        if panel["id"] not in placed:
            out.add("R5")
        if "source" in panel and panel["source"] not in sources:
            out.add("R5")
        if not set(panel.get("operations", [])) <= set(op_by):
            out.add("R5")
        for step in panel.get("transform", []):
            if any(v not in var_by for v in var_refs(step.get("value"))):
                out.add("R5")
    for source in sources.values():
        for value in source.get("params", {}).values():
            if any(v not in var_by for v in var_refs(value)):
                out.add("R5")
    for interaction in interactions:
        targets = [
            (interaction["panel"], panel_by),
            (interaction.get("view"), view_ids),
            (interaction.get("target"), panel_by),
            (interaction.get("variable"), var_by),
            (interaction.get("operation"), op_by),
        ]
        if any(value is not None and value not in pool for value, pool in targets):
            out.add("R5")
    for op in operations:
        if op["ref"]["source"] not in sources:
            out.add("R5")

    # R6: grid and layout coherence.
    for view in views:
        layout = view["layout"]
        regions = layout.get("regions", [])
        role = {r["id"]: r["role"] for r in regions}
        roles = [r["role"] for r in regions]
        if len(roles) != len(set(roles)):
            out.add("R6")
        tabs = layout.get("tabs", [])
        if tabs and regions and "main" not in roles:
            out.add("R6")
        seen_panels = []
        boxes = []
        for item in layout["items"]:
            seen_panels.append(item["panel"])
            if item["col"] + item["width"] > COLUMNS:
                out.add("R6")
            if bool(regions) != ("region" in item):
                out.add("R6")
            in_main = not regions or role.get(item.get("region")) == "main"
            if tabs and in_main and "tab" not in item:
                out.add("R6")
            if "tab" in item and (not tabs or not in_main):
                out.add("R6")
            boxes.append(
                (
                    (item.get("region"), item.get("tab")),
                    item["col"],
                    item["row"],
                    item["width"],
                    item["height"],
                )
            )
        if len(seen_panels) != len(set(seen_panels)):
            out.add("R6")
        for i, a in enumerate(boxes):
            for b in boxes[i + 1 :]:
                if (
                    a[0] == b[0]
                    and a[1] < b[1] + b[3]
                    and b[1] < a[1] + a[3]
                    and a[2] < b[2] + b[4]
                    and b[2] < a[2] + a[4]
                ):
                    out.add("R6")

    # R8: extensions only when registered, and valid against the registered schema.
    def extension_ok(container):
        for key, value in container.items():
            if key.startswith("x-"):
                ext = ctx.extensions.get(key)
                if ext is None or not instance_valid(ext["schema"], value):
                    return False
        return True

    if not extension_ok(doc) or not all(extension_ok(p) for p in panels):
        out.add("R8")

    interactions_of: dict[str, list] = {}
    for interaction in interactions:
        interactions_of.setdefault(interaction["panel"], []).append(interaction)

    for panel in panels:
        comp = ctx.component(panel)
        source = sources.get(panel.get("source"))
        st = ctx.source_types.get(source["type"]) if source else None
        output = st["outputs"].get(panel["output"]) if st else None
        # R9: options, operations and triggers against the component.
        if comp is not None:
            if not instance_valid(comp["options"], panel.get("options", {})):
                out.add("R9")
            if panel.get("operations") and not comp["operations"]:
                out.add("R9")
            for interaction in interactions_of.get(panel["id"], []):
                if interaction["trigger"] not in comp["events"]:
                    out.add("R9")
        # R10: data binding.
        if comp is not None:
            if not comp["accepts"] and "source" in panel:
                out.add("R10")
            if comp["accepts"] and "source" not in panel:
                out.add("R10")
        if st is not None and output is None:
            out.add("R10")
        if comp is not None and output is not None and output["shape"] not in comp["accepts"]:
            out.add("R10")
        # R13: fallback.
        fallback = panel.get("fallback", {}).get("component")
        if fallback is not None:
            fcomp = ctx.components.get(fallback)
            usable = fallback in CORE and fcomp is not None and fallback != panel["component"]
            if usable and "source" not in panel:
                usable = not fcomp["accepts"]
            if usable and output is not None:
                usable = output["shape"] in fcomp["accepts"]
            if not usable:
                out.add("R13")

    # R11: parameters against the source type.
    for source in sources.values():
        st = ctx.source_types.get(source["type"])
        if st is None:
            continue
        params = source.get("params", {})
        bound = {k for k, v in params.items() if isinstance(v, dict)}
        for name in bound:
            allowed = st.get("variables", {}).get(name)
            var = var_by.get(params[name]["var"])
            if allowed is None or (var is not None and var["type"] not in allowed):
                out.add("R11")
        schema = copy.deepcopy(st["params"])
        if "required" in schema:
            schema["required"] = [r for r in schema["required"] if r not in bound]
        if not instance_valid(schema, {k: v for k, v in params.items() if k not in bound}):
            out.add("R11")

    # R12: compat summarises the components the panels use.
    used: dict[str, str] = {}
    for panel in panels:
        current = used.get(panel["component"])
        if current is None or semver(panel["version"]) > semver(current):
            used[panel["component"]] = panel["version"]
    if doc["compat"]["components"] != used:
        out.add("R12")

    # R14: variables.
    for var in variables:
        options = var.get("options", [])
        if len(options) != len(set(options)):
            out.add("R14")
        if var["type"] == "enum" and "default" in var and var["default"] not in options:
            out.add("R14")

    # R15: interactions.
    seen = set()
    for interaction in interactions:
        key = (interaction["panel"], interaction["trigger"])
        if key in seen:
            out.add("R15")
        seen.add(key)
        if interaction["do"] == "select" and interaction.get("target") == interaction["panel"]:
            out.add("R15")
        if interaction["do"] == "invoke-operation" and interaction["operation"] in op_by:
            origin = panel_by.get(interaction["panel"], {})
            if interaction["operation"] not in origin.get("operations", []):
                out.add("R15")
    return out


def catalog_rules(doc) -> set[str]:
    out: set[str] = set()
    types = [c["type"] for c in doc["components"]]
    namespaces = [e["ns"] for e in doc.get("extensions", [])]
    if len(types) != len(set(types)) or len(namespaces) != len(set(namespaces)):
        out.add("R4")
    for item in (*doc["components"], *doc.get("extensions", [])):
        schema = item.get("options", item.get("schema"))
        if not embedded_valid(schema):
            out.add("R21")
    for comp in doc["components"]:
        ns = comp["type"].split(".")[0] if comp["type"].startswith("x-") else None
        if ns is not None and ns not in namespaces:
            out.add("R21")
    return out


def source_type_rules(doc) -> set[str]:
    out: set[str] = set()
    ids = [o["id"] for o in doc["operations"]]
    if len(ids) != len(set(ids)):
        out.add("R4")
    response = doc["response"].get("schema")
    if not embedded_valid(doc["params"]) or (response is not None and not embedded_valid(response)):
        out.add("R22")
    declared = doc["params"].get("properties", {})
    if not set(doc.get("variables", {})) <= set(declared):
        out.add("R22")
    if response is not None and not all(path_declared(response, p) for p in source_type_paths(doc)):
        out.add("R22")
    major = int(doc["id"].rsplit(".v", 1)[1])
    if semver(doc["version"])[0] != major:
        out.add("R22")
    return out


# --------------------------------------------------------------------------- pipeline


class Schemas:
    def __init__(self):
        js = jsonschema_mod()
        from referencing import Registry, Resource

        if not SCHEMA_ROOT.is_dir():
            pytest.skip("candidate schema checkout unavailable")
        loaded = {
            k: json.loads((SCHEMA_ROOT / f).read_text(encoding="utf-8"))
            for k, f in SCHEMA_FILES.items()
        }
        registry = Registry().with_resources(
            (s["$id"], Resource.from_contents(s)) for s in loaded.values()
        )
        self.raw = loaded
        self.validators = {
            k: js.Draft202012Validator(s, registry=registry)
            for k, s in loaded.items()
            if k != "common"
        }

    def valid(self, fmt, value) -> bool:
        return self.validators[fmt].is_valid(value)


_SCHEMAS: Schemas | None = None


def schemas() -> Schemas:
    global _SCHEMAS
    if _SCHEMAS is None:
        _SCHEMAS = Schemas()
    return _SCHEMAS


def load_value(path: Path):
    _, value, reading = read_document(path)
    assert not reading.findings, (path, reading.findings)
    return value


def registry_entries(case=None) -> list[dict]:
    spec = {**INDEX["context"], **(case or {}).get("context", {})}
    return spec["registry"]


# --------------------------------------------------------------------------- R25: registry


def registry_codes(entries: list[dict]) -> set[str]:
    """R25 on the content of a trusted registry, entries {id, version, digest, path}.

    The key is the id: two entries with one id refuse the registry whatever their versions.
    Every entry must be a valid source type with exactly its id, version and digest.
    """
    ok = len({e["id"] for e in entries}) == len(entries)
    for entry in entries:
        codes, value = check_file("source-type", CORPUS_DIR / entry["path"], None)
        if codes or (value["id"], value["version"], digest(value)) != (
            entry["id"],
            entry["version"],
            entry["digest"],
        ):
            ok = False
    return set() if ok else {"R25"}


def load_registry(entries: list[dict]) -> dict[str, dict]:
    """The definitions a player may use: a refused registry gives none (R25)."""
    if registry_codes(entries):
        return {}
    return {e["id"]: load_value(CORPUS_DIR / e["path"]) for e in entries}


def install(registry: dict[str, dict], definition) -> tuple[set[str], dict[str, dict]]:
    """R25: the operator's install. Refused when the id is present, whatever the version."""
    if check_value("source-type", definition, None) or definition["id"] in registry:
        return {"R25"}, registry
    return set(), {**registry, definition["id"]: definition}


def reinstall(
    registry: dict[str, dict], type_id: str, replaces: str, definition
) -> tuple[set[str], dict[str, dict]]:
    """R25: the operator's explicit replacement of the entry `type_id` whose digest is
    `replaces`. Anything else (no such entry, a stale digest, another id, an invalid
    definition) is refused and changes nothing."""
    current = registry.get(type_id)
    if (
        current is None
        or digest(current) != replaces
        or definition.get("id") != type_id
        or check_value("source-type", definition, None)
    ):
        return {"R25"}, registry
    return set(), {**registry, type_id: definition}


def context_for(case) -> Context:
    """The catalog and the trusted registry of the case (R24, R25)."""
    spec = {**INDEX["context"], **case.get("context", {})}
    catalog = load_value(CORPUS_DIR / spec["catalog"])
    return Context(catalog, list(load_registry(spec["registry"]).values()))


def check_file(fmt: str, path: Path, ctx: Context | None) -> tuple[set[str], object]:
    """Codes for one file: R2, then R1, then SCHEMA, then the semantic rules."""
    if path.stat().st_size > MAX_BYTES:  # R2 comes first: nothing of an oversized file is read
        return {"R2"}, None
    data = path.read_bytes()
    _, value, reading = parse_document(path, data)
    if reading.findings:
        return {"R1"}, value
    return check_value(fmt, value, ctx), value


def check_value(fmt: str, value, ctx: Context | None) -> set[str]:
    """R2 on the canonical form, then SCHEMA, then the semantic rules, for a value already read."""
    if len(jcs(value).encode("utf-8")) > MAX_BYTES:  # R2 first, also for a value already read
        return {"R2"}
    if not schemas().valid(fmt, value):
        return {"SCHEMA"}
    codes = set()
    if depth(value) > MAX_DEPTH:
        codes.add("R3")
    if not inert(value, fmt):
        codes.add("R7")
    if fmt == "view":
        codes |= view_rules(value, ctx)
    elif fmt == "components":
        codes |= catalog_rules(value)
    elif fmt == "source-type":
        codes |= source_type_rules(value)
    return codes


def app_bytes(directory: Path) -> int:
    return sum(p.stat().st_size for p in directory.rglob("*") if p.is_file())


def pins(app) -> dict[str, tuple[str, str]]:
    """The source types a package requires: id -> (version, digest)."""
    return {e["id"]: (e["version"], e["digest"]) for e in app["source_types"]}


def check_app(directory: Path, ctx: Context) -> set[str]:
    """R2 (aggregate), then the index, then R23 over every file.

    The views are validated against the definitions their requirements pin: a proposal of
    the package that matches its requirement, or a trusted definition with the same id,
    version and digest. This checks that the package is coherent; it never makes a proposal
    trusted, and resolution (R24) never looks at proposals.
    """
    if app_bytes(directory) > MAX_APP_BYTES:
        return {"R2"}
    index_path = directory / "seif-app.json"
    codes, app = check_file("app", index_path, None)
    if codes - {"R3", "R7"}:
        return codes
    listed = {"seif-app.json"}
    pinned = []
    for entry in app["source_types"]:
        if "proposal" not in entry:
            st = ctx.source_types.get(entry["id"])
            if st is not None and (st["version"], digest(st)) == (
                entry["version"],
                entry["digest"],
            ):
                pinned.append(st)
            continue
        listed.add(entry["proposal"])
        path = directory / entry["proposal"]
        if not path.is_file():
            codes.add("R23")
            continue
        sub, value = check_file("source-type", path, None)
        codes |= sub
        if not sub:
            if (value["id"], value["version"], digest(value)) != (
                entry["id"],
                entry["version"],
                entry["digest"],
            ):
                codes.add("R23")
            else:
                pinned.append(value)
    ids = [e["id"] for e in app["source_types"]]
    paths = [e["path"] for e in app["views"]] + [
        e["proposal"] for e in app["source_types"] if "proposal" in e
    ]
    if len(ids) != len(set(ids)) or len(paths) != len(set(paths)):
        codes.add("R4")
    # A requirement listed twice is R4 and pins nothing: never pick one of the two.
    full = Context(ctx.catalog, [st for st in pinned if ids.count(st["id"]) == 1])
    for entry in app["views"]:
        listed.add(entry["path"])
        path = directory / entry["path"]
        if not path.is_file():
            codes.add("R23")
            continue
        sub, value = check_file("view", path, full)
        codes |= sub
        if not sub:
            if digest(value) != entry["digest"] or value["project"]["ref"] != app["project"]["ref"]:
                codes.add("R23")
            if not {s["type"] for s in value.get("sources", {}).values()} <= set(ids):
                codes.add("R23")
    present = {p.relative_to(directory).as_posix() for p in directory.rglob("*") if p.is_file()}
    if present != listed:
        codes.add("R23")
    return codes


def check_case(case) -> set[str]:
    path = CORPUS_DIR / case["path"]
    if case["format"] == "registry":
        return registry_codes(case["entries"])
    if case["format"] == "app":
        return check_app(path, context_for(case))
    ctx = context_for(case) if case["format"] == "view" else None
    return check_file(case["format"], path, ctx)[0]


# --------------------------------------------------------------------------- R16, R17, R18: resolution


def trusted(ctx: Context, type_id: str, required=None):
    """R24: the trusted definition of a source type, or the reason there is none.

    `ctx.source_types` is the player's trusted registry. `required` is id -> (version,
    digest) when the view comes from a package: the requirement must match the installed
    entry exactly. A definition carried by the package is never consulted.
    """
    st = ctx.source_types.get(type_id)
    if st is None:
        return None, "SOURCE_TYPE_UNKNOWN"
    if required is not None and required.get(type_id) != (st["version"], digest(st)):
        return None, "SOURCE_TYPE_MISMATCH"
    return st, None


def operation_state(effect: str, gate, availability: str = "OK") -> dict:
    """The rows of R17 after the operation is found, in the trusted registry or live."""
    if effect == "read":
        if availability == "OK":
            return {"state": "AVAILABLE", "effect": effect}
        return {"state": "UNAVAILABLE", "reason": "SOURCE_UNSUPPORTED", "effect": effect}
    if effect not in EFFECTS or effect == "unknown":
        return {"state": "UNAVAILABLE", "reason": "EFFECT_NOT_CURATED", "effect": "unknown"}
    if not gate:
        return {"state": "UNAVAILABLE", "reason": "GATE_MISSING", "effect": effect}
    return {"state": "UNAVAILABLE", "reason": "WRITE_NOT_ENABLED", "effect": effect}


def resolve(doc, ctx: Context, required=None) -> dict:
    """R16, R17 and R24 against the trusted registry; `required` for a view of a package."""
    renderer = ctx.catalog["renderer"]["version"]
    out = {
        "renderer": "COMPATIBLE"
        if satisfies(renderer, doc["compat"]["renderer"])
        else "RENDERER_INCOMPATIBLE",
        "panels": {},
        "operations": {},
    }
    sources = doc.get("sources", {})
    for panel in doc["panels"]:
        known = ctx.components.get(panel["component"])
        source = sources.get(panel.get("source"))
        reason = trusted(ctx, source["type"], required)[1] if source else None
        if known is None:
            entry = {"state": "UNAVAILABLE", "reason": "COMPONENT_UNKNOWN"}
        elif not satisfies(known["version"], panel["version"]):
            entry = {"state": "UNAVAILABLE", "reason": "COMPONENT_VERSION"}
        elif reason is not None:
            entry = {"state": "UNAVAILABLE", "reason": reason}
        else:
            entry = {"state": "BOUND"}
        if entry["state"] == "UNAVAILABLE":
            fallback = panel.get("fallback", {})
            entry["fallback"] = (
                fallback.get("component") if reason is None and fallback.get("component") else None
            )
        out["panels"][panel["id"]] = entry
    for op in doc.get("operations", []):
        st, reason = trusted(ctx, sources[op["ref"]["source"]]["type"], required)
        declared = {o["id"]: o for o in st["operations"]} if st else {}
        if st is None:
            entry = {"state": "UNAVAILABLE", "reason": reason}
        elif op["ref"]["id"] in declared:
            found = declared[op["ref"]["id"]]
            entry = operation_state(found["effect"], found.get("gate"))
        elif "dynamic_operations" in st:
            entry = {"state": "DEFERRED"}
        else:
            entry = {"state": "UNAVAILABLE", "reason": "OPERATION_UNKNOWN"}
        out["operations"][op["id"]] = entry
    return out


def resolve_deferred(operation_id: str, live_operations: list) -> dict:
    """R17 at read time: a DEFERRED operation looked up in the live response's operations[]
    (seif.inspect.v2 section 6.2), never in a manifest or a package."""
    found = next((o for o in live_operations if o.get("id") == operation_id), None)
    if found is None:
        return {"state": "UNAVAILABLE", "reason": "OPERATION_UNKNOWN"}
    return operation_state(
        found.get("effect", "unknown"), found.get("gate"), found.get("availability", "")
    )


def parse_time(text: str) -> datetime:
    return datetime.fromisoformat(text.replace("Z", "+00:00"))


def freshness(source_type, output: str, observed_at: str, now: str) -> str:
    rule = source_type["outputs"][output].get("freshness", source_type["freshness"])
    age = (parse_time(now) - parse_time(observed_at)).total_seconds()
    return "fresh" if age <= rule["max_age_seconds"] else "stale"


# --------------------------------------------------------------------------- tests


def test_corpus_metadata():
    assert INDEX["protocol"] == "SEIF-VIEW-v1"
    assert INDEX["status"] == "candidate"
    assert INDEX["outside_conformance_baseline"] is True
    ids = [c["id"] for c in CASES]
    assert len(ids) == len(set(ids))
    valid = [c for c in CASES if c["valid"]]
    invalid = [c for c in CASES if not c["valid"]]
    assert len(valid) >= 12 and len(invalid) >= 30
    hostile = sorted(c["hostile"] for c in invalid if "hostile" in c)
    assert hostile == [f"H{n:02d}" for n in range(1, 22)]
    assert INDEX["inert_strings"] and INDEX["live_operations"]
    assert "source_types" not in INDEX["context"]
    assert all("source_types" not in c.get("context", {}) for c in CASES)


def test_every_file_of_the_corpus_is_a_case():
    covered = set()
    for case in CASES:
        path = CORPUS_DIR / case["path"]
        if path.is_dir():
            covered |= {p for p in path.rglob("*") if p.is_file()}
        else:
            covered.add(path)
    files = {p for p in (CORPUS_DIR / "valid").rglob("*") if p.is_file()}
    files |= {p for p in (CORPUS_DIR / "invalid").rglob("*") if p.is_file()}
    assert files == covered


def test_every_refusal_rule_has_an_invalid_case():
    codes = set()
    for case in CASES:
        if not case["valid"]:
            codes |= set(case["rules"])
    assert REFUSAL_RULES <= codes, sorted(REFUSAL_RULES - codes)
    assert "SCHEMA" in codes


@pytest.mark.parametrize("case", [c for c in CASES if c["valid"]], ids=lambda c: c["id"])
def test_valid_case(case):
    assert check_case(case) == set()
    if case["format"] != "app":
        value = load_value(CORPUS_DIR / case["path"])
        assert value["schema"] == FORMATS[case["format"]]
        assert digest(value) == case["digest"]
    else:
        app = load_value(CORPUS_DIR / case["path"] / "seif-app.json")
        assert digest(app) == case["digest"]


@pytest.mark.parametrize("case", [c for c in CASES if not c["valid"]], ids=lambda c: c["id"])
def test_invalid_case(case):
    assert check_case(case) == set(case["rules"])


@pytest.mark.parametrize(
    "case",
    [c for c in CASES if not c["valid"] and c["format"] not in {"app", "registry"}],
    ids=lambda c: c["id"],
)
def test_schema_agrees_with_the_code(case):
    """SCHEMA cases fail the schema; R cases pass it (on the lenient reading for R1)."""
    _, value, _ = read_document(CORPUS_DIR / case["path"])
    assert schemas().valid(case["format"], value) is (case["rules"] != ["SCHEMA"])


def _resolutions(case) -> dict:
    ctx = context_for(case)
    if case["format"] != "app":
        return {"": resolve(load_value(CORPUS_DIR / case["path"]), ctx)}
    directory = CORPUS_DIR / case["path"]
    app = load_value(directory / "seif-app.json")
    return {
        e["path"]: resolve(load_value(directory / e["path"]), ctx, pins(app)) for e in app["views"]
    }


@pytest.mark.parametrize("case", [c for c in CASES if "resolution" in c], ids=lambda c: c["id"])
def test_resolution(case):
    results = _resolutions(case)
    expected = case["resolution"] if case["format"] == "app" else {"": case["resolution"]}
    assert results == expected
    for result in results.values():
        for entry in result["panels"].values():
            assert entry.get("reason", "COMPONENT_UNKNOWN") in PANEL_REASONS
        for entry in result["operations"].values():
            assert entry.get("reason", "SOURCE_TYPE_UNKNOWN") in OPERATION_REASONS
            assert entry["state"] != "AVAILABLE" or entry["effect"] == "read"


def test_registry_entries_pin_their_definitions():
    """R24, R25: every context registry is what an operator installed, by id, version and
    digest, with one entry per id."""
    for case in [None, *CASES]:
        entries = registry_entries(case)
        assert entries
        assert registry_codes(entries) == set(), (case or {}).get("id")
        assert len(load_registry(entries)) == len(entries)


REGISTRY_CASES = [c for c in CASES if c["format"] == "registry"]


@pytest.mark.parametrize("case", REGISTRY_CASES, ids=lambda c: c["id"])
def test_a_refused_registry_resolves_nothing(case):
    """R25: the attack of the reverification. The registry holds the operator's lab entry
    and a second definition of the same id with training.pause as read. It is refused as a
    whole, so the lab view gets no trusted source type and pause-training never becomes
    AVAILABLE. The expected resolution is in the case."""
    assert not case["valid"] and case["rules"] == ["R25"]
    assert {e["path"] for e in case["entries"]} >= {case["path"]}
    assert load_registry(case["entries"]) == {}
    catalog = load_value(CORPUS_DIR / INDEX["context"]["catalog"])
    view = load_value(CORPUS_DIR / case["view"])
    result = resolve(view, Context(catalog, []))
    assert result == case["view_resolution"]
    assert all(o["state"] != "AVAILABLE" for o in result["operations"].values())


def test_a_registry_never_picks_one_of_two_definitions():
    """R25 in memory: with the default registry plus the colliding definition, whatever the
    order, there is no last-one-wins and no first-one-wins."""
    catalog = load_value(CORPUS_DIR / INDEX["context"]["catalog"])
    trusted_lab = load_value(
        CORPUS_DIR / "valid/source-types/legal-training-lab.snapshot.v1.source-type.json"
    )
    for name in ("1.0.0", "1.1.0"):
        other = load_value(
            CORPUS_DIR
            / f"invalid/registries/legal-training-lab.snapshot.v1-{name}-pause-read.source-type.json"
        )
        assert other["id"] == trusted_lab["id"] and digest(other) != digest(trusted_lab)
        for pair in ([trusted_lab, other], [other, trusted_lab]):
            with pytest.raises(ValueError, match="R25"):
                Context(catalog, pair)


def _registry_from(spec) -> dict[str, dict]:
    entries = spec if spec is not None else INDEX["context"]["registry"]
    registry = load_registry(entries)
    assert registry, "the starting registry of an act must pass R25"
    return registry


@pytest.mark.parametrize("vector", INDEX["registry_acts"], ids=lambda v: v["id"])
def test_registry_act(vector):
    """R25: install and reinstall, the operator's two acts, outside any manifest or package."""
    before = _registry_from(vector.get("registry"))
    definition = load_value(CORPUS_DIR / vector["definition"])
    if vector["act"] == "install":
        codes, after = install(before, definition)
    else:
        codes, after = reinstall(before, vector["type"], vector["replaces"], definition)
    assert sorted(codes) == vector["expect"]["codes"]
    assert {k: digest(v) for k, v in after.items()} == vector["expect"]["registry"]
    if codes:
        assert after is before


def test_registry_acts_cover_every_refusal():
    """Each way R25 refuses an act has a vector, and an accepted reinstall exists."""
    acts = INDEX["registry_acts"]
    refused = {v["refusal"] for v in acts if v["expect"]["codes"]}
    assert refused == {
        "install-duplicate-id-other-version",
        "install-duplicate-id-same-version",
        "install-identical-definition",
        "install-invalid-definition",
        "reinstall-stale-replaces",
        "reinstall-absent-id",
        "reinstall-other-id",
        "reinstall-invalid-definition",
    }
    assert any(v["act"] == "reinstall" and not v["expect"]["codes"] for v in acts)
    assert any(v["act"] == "install" and not v["expect"]["codes"] for v in acts)


def test_a_proposal_never_resolves_an_operation():
    """R24: the same package resolves the same way whatever its proposals say."""
    for case in [c for c in CASES if c["format"] == "app" and "resolution" in c]:
        directory = CORPUS_DIR / case["path"]
        app = load_value(directory / "seif-app.json")
        ctx = context_for(case)
        for entry in app["views"]:
            view = load_value(directory / entry["path"])
            for op_id, result in resolve(view, ctx, pins(app))["operations"].items():
                op = next(o for o in view["operations"] if o["id"] == op_id)
                type_id = view["sources"][op["ref"]["source"]]["type"]
                if trusted(ctx, type_id, pins(app))[0] is None:
                    assert result["state"] == "UNAVAILABLE", (case["id"], op_id)


@pytest.mark.parametrize("vector", INDEX["live_operations"], ids=lambda v: v["id"])
def test_deferred_operation_resolves_from_the_live_response(vector):
    st = load_value(CORPUS_DIR / vector["source_type"])
    assert "dynamic_operations" in st
    assert vector["source_type"] in {e["path"] for e in registry_entries()}
    assert vector["operation"] not in {o["id"] for o in st["operations"]}
    assert resolve_deferred(vector["operation"], vector["response_operations"]) == vector["expect"]


@pytest.mark.parametrize("vector", INDEX["freshness"], ids=lambda v: v["id"])
def test_freshness(vector):
    st = load_value(CORPUS_DIR / vector["source_type"])
    assert freshness(st, vector["output"], vector["observed_at"], vector["now"]) == vector["expect"]


def test_equivalent_json_and_yaml_have_one_digest():
    pairs = INDEX["same_digest"]
    assert pairs
    for left, right in pairs:
        a = load_value(CORPUS_DIR / left)
        b = load_value(CORPUS_DIR / right)
        assert a == b and digest(a) == digest(b)


def test_layout_is_part_of_the_view_digest_so_personalization_stays_outside():
    """R19: an exported layout change is a new manifest; a local move must not touch the file."""
    value = load_value(CORPUS_DIR / "valid/views/legal-training-lab.view.yaml")
    moved = copy.deepcopy(value)
    moved["views"][0]["layout"]["items"][0]["row"] = 40
    assert digest(moved) != digest(value)
    assert "release" not in value


def test_every_core_component_is_in_the_initial_catalog():
    catalog = load_value(CORPUS_DIR / INDEX["context"]["catalog"])
    assert [c["type"] for c in catalog["components"]] == list(CORE)
    assert all(c["version"] == "1.0.0" for c in catalog["components"])
    assert catalog.get("extensions", []) == []


@pytest.mark.parametrize(
    "vector", INDEX["inert_strings"], ids=lambda v: f"{v['text']!r}"[:40] + f"-{v['inert']}"
)
def test_inert_string(vector):
    """R7 string by string, with its documented false positives (inert: false, prose)."""
    assert (not unsafe_string(vector["text"], vector.get("regex", False))) is vector["inert"]


@pytest.mark.parametrize(
    "path,declared",
    [
        ("catalog.dataset", True),
        ("catalog.notdeclared", False),
        ("metrics.step", True),
        ("metrics.notdeclared", False),
        ("last_event.time", True),
        ("last_event.time.deeper", False),
        ("run_config.anything", False),
        ("notdeclared", False),
    ],
)
def test_path_declared_walks_every_segment(path, declared):
    """R22: each segment, including the items of an array, is a declared property."""
    st = load_value(
        CORPUS_DIR / "valid/source-types/legal-training-lab.snapshot.v1.source-type.json"
    )
    assert path_declared(st["response"]["schema"], path) is declared


def test_path_declared_follows_refs_and_branches():
    schema = {
        "$defs": {"Item": {"type": "object", "properties": {"id": {"type": "string"}}}},
        "type": "object",
        "properties": {
            "list": {"type": "array", "items": {"$ref": "#/$defs/Item"}},
            "either": {"anyOf": [{"properties": {"a": {}}}, {"properties": {"b": {}}}]},
            "open": {"type": "object", "additionalProperties": True},
        },
    }
    assert path_declared(schema, "list.id")
    assert not path_declared(schema, "list.name")
    assert path_declared(schema, "either.a") and path_declared(schema, "either.b")
    assert not path_declared(schema, "open.x")


ENVIRONMENT_GRAPH = ROOT.parent / "seif-schema/experiments/environment-graph"


REGISTRY_BACKED = [
    e["path"]
    for e in INDEX["context"]["registry"]
    if "registry" in json.loads((CORPUS_DIR / e["path"]).read_text(encoding="utf-8"))["response"]
]


@pytest.mark.parametrize("path", REGISTRY_BACKED, ids=lambda p: Path(p).name)
def test_paths_of_registry_backed_response_schemas_are_declared(path):
    """R22 against the registry schema when the response is named by response.registry."""
    st = load_value(CORPUS_DIR / path)
    if not ENVIRONMENT_GRAPH.is_dir():
        pytest.skip("environment-graph schema checkout unavailable")
    registry = json.loads((ENVIRONMENT_GRAPH / "registry.json").read_text(encoding="utf-8"))

    def load(name):
        return json.loads((ENVIRONMENT_GRAPH / name).read_text(encoding="utf-8"))

    schema = load(registry["wire_schemas"][st["response"]["registry"]])
    for field_path in source_type_paths(st):
        assert path_declared(schema, field_path, load), field_path
        assert not path_declared(schema, field_path + ".notdeclared", load), field_path


def test_yaml_reader_uses_the_core_schema():
    value, reading = read_yaml(b"a: on\nb: yes\nc: 0o17\nd: '1'\ne: 2026-12-05\n")
    assert value == {"a": "on", "b": "yes", "c": 15, "d": "1", "e": "2026-12-05"}
    assert not reading.findings
    _, reading = read_yaml(b"true: 1\n")
    assert reading.findings
    _, reading = read_yaml(b"a: 1\n---\nb: 2\n")
    assert reading.findings


def test_jcs_numbers():
    assert jcs({"b": 1, "a": [1.0, 0.5, 1e21, 1e-7, -0.0, 123456789.125]}) == (
        '{"a":[1,0.5,1e+21,1e-7,0,123456789.125],"b":1}'
    )
    assert jcs({"\u20ac": 1, "\u00e9": 2, "z": 3}) == '{"z":3,"\u00e9":2,"\u20ac":1}'


def test_spec_names_every_rule_and_reason():
    if not SPEC.is_file():
        pytest.skip("seif-protocol checkout unavailable")
    text = SPEC.read_text(encoding="utf-8")
    for code in sorted(REFUSAL_RULES | RUNTIME_RULES):
        assert f"**{code}" in text, code
    for reason in sorted(
        PANEL_REASONS | OPERATION_REASONS | {"RENDERER_INCOMPATIBLE", "DEFERRED", "BOUND"}
    ):
        assert f"`{reason}`" in text, reason
    for component in CORE:
        assert f"`{component}`" in text, component
    r7 = text[text.index("**R7 ·") : text.index("**R8 ·")]
    for program in PROGRAMS:
        assert f"`{program}`" in r7, program
    for operator in SHELL_OPERATORS:
        assert f"`{operator}`" in r7 or operator == "`", operator
    assert "1048576" in text and "**R24 · Trusted source types.**" in text
    assert "**R25 · Registry.**" in text
    registry = text[text.index("### 6.1 Trusted registry") : text.index("## 7. ")]
    assert "**Install**" in registry and "**Reinstall**" in registry


# --------------------------------------------------------------------------- R2 first, R7 linear


def _spec_patterns() -> dict[str, tuple[str, str]]:
    """The normative patterns of R7: name -> (flags, pattern)."""
    text = SPEC.read_text(encoding="utf-8")
    block = re.search(r"```r7-patterns\n(.*?)```", text, re.DOTALL)
    assert block, "the spec has no r7-patterns block"
    out = {}
    for line in block.group(1).splitlines():
        name, flags, pattern = line.split(None, 2)
        out[name] = ("" if flags == "-" else flags, pattern)
    return out


def test_spec_patterns_are_the_ones_the_code_runs():
    if not SPEC.is_file():
        pytest.skip("seif-protocol checkout unavailable")
    code = {
        "url": URL,
        "scheme": SCHEME,
        "root": ROOT_START,
        "drive": DRIVE,
        "path": EMBEDDED_PATH,
        "dot-segment": DOT_SEGMENT,
        "shebang": SHEBANG,
        "option": OPTION_AFTER_PROGRAM,
        "program": PROGRAM_LINE,
        "markup": MARKUP,
    }
    spec = _spec_patterns()
    assert set(spec) == set(code)
    for name, regex in code.items():
        flags, pattern = spec[name]
        wanted = (re.IGNORECASE if "i" in flags else 0) | (re.MULTILINE if "m" in flags else 0)
        assert regex.flags & (re.IGNORECASE | re.MULTILINE) == wanted, name
        # `$` of the spec is the end of the string, `\Z` in Python (no pattern has another `$`).
        assert regex.pattern == pattern.replace("$", r"\Z"), name


def test_spec_orders_r2_before_everything():
    if not SPEC.is_file():
        pytest.skip("seif-protocol checkout unavailable")
    text = SPEC.read_text(encoding="utf-8")
    order = text[text.index("## 8. Validation order") : text.index("## 9. ")]
    assert order.index("1. size (R2)") < order.index("2. reading (R1)")
    r2 = text[text.index("**R2 ·") : text.index("**R3 ·")]
    assert "before every other rule" in r2
    r7 = text[text.index("**R7 ·") : text.index("**R8 ·")]
    assert "linear" in r7 and "view-long-text" in r7


def test_r2_is_checked_before_the_file_is_read(tmp_path):
    """An oversized file is R2 alone: it is not even parsed (these bytes are not JSON)."""
    for name in ("big.view.json", "big.view.yaml"):
        path = tmp_path / name
        path.write_bytes(b"\xff" * (MAX_BYTES + 1))
        assert check_file("view", path, None) == ({"R2"}, None)
    exact = tmp_path / "exact.view.json"
    exact.write_bytes(b" " * (MAX_BYTES - 2) + b"{}")
    assert check_file("view", exact, None)[0] != {"R2"}  # the limit itself is allowed


def test_r2_is_checked_before_the_file_is_read_by_the_reader(tmp_path, monkeypatch):
    """The size comes from `stat`: for a file above the limit no reader is called."""
    path = tmp_path / "big.view.json"
    path.write_bytes(b"\xff" * (MAX_BYTES + 1))

    def forbidden(*args, **kwargs):
        raise AssertionError("an oversized file must not be read")

    monkeypatch.setattr(Path, "read_bytes", forbidden)
    monkeypatch.setattr(Path, "read_text", forbidden)
    monkeypatch.setattr(Path, "open", forbidden)
    assert check_file("view", path, None) == ({"R2"}, None)


def test_r2_applies_to_a_value_already_read():
    """A valid view whose canonical form is above the limit is R2 alone, not SCHEMA or R7."""
    case = next(c for c in CASES if c["id"] == "view-long-text")
    value = load_value(CORPUS_DIR / case["path"])
    ctx = context_for(case)
    assert check_value("view", value, ctx) == set()
    big = copy.deepcopy(value)
    options = big["panels"][0]["options"]
    options["content"] += "a" * (MAX_BYTES + 100 - len(jcs(big).encode("utf-8")))
    assert len(jcs(big).encode("utf-8")) == MAX_BYTES + 100
    assert check_value("view", big, ctx) == {"R2"}
    options["content"] = options["content"][:-100]  # exactly at the limit: not R2
    assert len(jcs(big).encode("utf-8")) == MAX_BYTES
    assert check_value("view", big, ctx) != {"R2"}


ADVERSARIAL = {
    "token-run": "a" * 200_000,
    "token-run-with-separators": "ab-" * 66_000,
    "scheme-like-words": "http" * 50_000,
    "dots": "a." * 100_000,
    "spaces-then-word": " " * 100_000 + "a" * 100_000,
    "word-then-spaces": "a" + " " * 200_000 + "x",
    "words": "a " * 100_000,
    "words-and-dashes": "a -" * 66_000,
    "program-lines": ("sh" + " " * 20 + "\n") * 8_000,
    "blank-lines": "\n" * 200_000,
    "indented-lines": "\n  " * 66_000,
    "tabs": "\t \t" * 66_000,
    "slashes": "/" * 200_000,
    "dot-dot": ".." * 100_000,
    "colons": "a:" * 100_000,
    "markup": "<" * 200_000,
}


@pytest.mark.parametrize("name", sorted(ADVERSARIAL))
def test_every_lexical_check_of_r7_is_linear(name):
    """Each pattern, on 200 000 characters built to hurt a backtracking engine, in under a second."""
    text = ADVERSARIAL[name]
    for regex in (
        URL, SCHEME, ROOT_START, DRIVE, EMBEDDED_PATH, DOT_SEGMENT, SHEBANG,
        OPTION_AFTER_PROGRAM, PROGRAM_LINE, MARKUP, CREDENTIAL_KEY,
    ):  # fmt: skip
        start = time.perf_counter()
        regex.search(text)
        assert time.perf_counter() - start < 1.0, (name, regex.pattern[:40])


@pytest.mark.parametrize("case", [c for c in CASES if "max_seconds" in c], ids=lambda c: c["id"])
def test_case_with_a_time_budget(case):
    """The performance vector: a valid text of about 200 KB inside R2 validates fast."""
    size = (CORPUS_DIR / case["path"]).stat().st_size
    assert 150_000 < size <= MAX_BYTES
    start = time.perf_counter()
    codes = check_case(case)
    elapsed = time.perf_counter() - start
    assert codes == set()
    assert elapsed < case["max_seconds"], elapsed
