"""Candidate SEIF asset identities and in-memory conformance reference."""

from __future__ import annotations

import hashlib
import json
import math
import re
import sys
import unicodedata
from collections.abc import Iterator
from dataclasses import dataclass
from decimal import Decimal

import yaml

SKILL_PROTOCOL = "SEIF-SKILL-v1"
PROMPT_PROTOCOL = "SEIF-PROMPT-v1"
DIRECTORY = "agent-skills-dir/1"
LANGFUSE = "langfuse-prompt/1"
HUB = "langsmith-hub-prompt/1"

_SHA256 = re.compile(r"[0-9a-f]{64}")
_DIGEST = re.compile(r"sha256:[0-9a-f]{64}")
_SKILL_NAME = re.compile(r"[a-z0-9]+(?:-[a-z0-9]+)*")
_LANGFUSE_TAG = re.compile(r"@@@langfusePrompt:[^@]+@@@")
_LANGFUSE_CONTENT = {"type", "prompt", "config", "variables", "placeholders"}
_LANGFUSE_TRANSPORT = {
    "id",
    "name",
    "version",
    "labels",
    "tags",
    "createdAt",
    "updatedAt",
    "createdBy",
    "commitMessage",
    "projectId",
    "resolutionGraph",
}
_HUB_TRANSPORT = {"owner", "repo", "commit_hash", "examples"}
_HUB_REF = "$seif_hub_prompt_ref"
_MAX_SAFE_INTEGER = 2**53 - 1
_PATH_UNICODE_VERSION = "15.0.0"


class AssetError(ValueError):
    """Conformance rejection with a stable vector code."""


def sha256(data: bytes) -> str:
    return "sha256:" + hashlib.sha256(data).hexdigest()


def _number_to_jcs(number: float) -> str:
    if not math.isfinite(number):
        raise AssetError("invalid_number")
    if number == 0:
        return "0"
    # Python and ECMAScript use shortest round-tripping digits. JCS uses the
    # ECMAScript thresholds for switching between fixed and exponential form.
    decimal = Decimal(repr(number))
    if -6 <= decimal.adjusted() < 21:
        fixed = format(decimal, "f")
        return fixed.rstrip("0").rstrip(".") if "." in fixed else fixed
    mantissa, exponent = format(decimal, "e").split("e")
    if "." in mantissa:
        mantissa = mantissa.rstrip("0").rstrip(".")
    return f"{mantissa}e{int(exponent):+d}"


def jcs_bytes(value: object) -> bytes:
    def encode(data: object) -> str:
        if isinstance(data, dict):
            keys = sorted(data, key=lambda key: key.encode("utf-16-be"))
            return "{" + ",".join(encode(key) + ":" + encode(data[key]) for key in keys) + "}"
        if isinstance(data, list):
            return "[" + ",".join(map(encode, data)) + "]"
        if isinstance(data, float):
            return _number_to_jcs(data)
        return json.dumps(data, ensure_ascii=False, allow_nan=False, separators=(",", ":"))

    try:
        return encode(value).encode("utf-8")
    except UnicodeError as error:
        raise AssetError("invalid_unicode") from error


def _read_json(raw: bytes) -> dict:
    def pairs(items: list[tuple[str, object]]) -> dict:
        result = {}
        for key, value in items:
            if key in result:
                raise AssetError("duplicate_key")
            result[key] = value
        return result

    def integer(token: str) -> int:
        digits = token.removeprefix("-")
        if len(digits) > 16 or abs(int(token)) > _MAX_SAFE_INTEGER:
            raise AssetError("invalid_number")
        return int(token)

    def number(token: str) -> float | int:
        try:
            exact = Decimal(token)
        except ArithmeticError as error:
            raise AssetError("invalid_number") from error
        rounded = float(token)
        if (
            not exact.is_finite()
            or not math.isfinite(rounded)
            or (rounded == 0 and exact != 0)
            or abs(rounded) > _MAX_SAFE_INTEGER
        ):
            raise AssetError("invalid_number")
        return int(rounded) if rounded.is_integer() else rounded

    try:
        value = json.loads(
            raw.decode("utf-8"),
            object_pairs_hook=pairs,
            parse_int=integer,
            parse_float=number,
            parse_constant=number,
        )
    except UnicodeError as error:
        raise AssetError("invalid_unicode") from error
    except json.JSONDecodeError as error:
        raise AssetError("invalid_json") from error
    if not isinstance(value, dict):
        raise AssetError("invalid_export")
    # Validate Unicode throughout the export, including transport fields.
    jcs_bytes(value)
    return value


@dataclass(frozen=True)
class TreeEntry:
    path: str
    kind: str
    data: bytes = b""
    executable: bool = False
    complete: bool = True


@dataclass(frozen=True)
class AssetVersion:
    manifest: dict
    capture: bytes
    requires_review: tuple[str, ...] = ()

    @property
    def canonical_bytes(self) -> bytes:
        return jcs_bytes(self.manifest)

    @property
    def version_digest(self) -> str:
        return sha256(self.canonical_bytes)

    @property
    def capture_digest(self) -> str:
        return sha256(self.capture)


def _components(path: str) -> list[str]:
    try:
        path.encode("utf-8")
    except UnicodeError as error:
        raise AssetError("invalid_path") from error
    parts = path.split("/")
    if (
        not path
        or re.match(r"^[A-Za-z]:", path)
        or any(char in path for char in ("\\", "\0"))
        or any(part in {"", ".", ".."} for part in parts)
    ):
        raise AssetError("invalid_path")
    if path != unicodedata.normalize("NFC", path):
        raise AssetError("non_nfc_path")
    return parts


def _skill_metadata(root_name: str, data: bytes) -> None:
    try:
        lines = data.decode("utf-8-sig").splitlines()
        end = lines.index("---", 1)
        metadata = yaml.safe_load("\n".join(lines[1:end]))
    except (ValueError, UnicodeError, yaml.YAMLError) as error:
        raise AssetError("invalid_skill") from error
    if lines[0] != "---" or not isinstance(metadata, dict) or metadata.get("name") != root_name:
        raise AssetError("invalid_skill")
    description = metadata.get("description")
    if not isinstance(description, str) or not description.strip() or len(description) > 1024:
        raise AssetError("invalid_skill")


def directory_version(root_name: str, tree: list[TreeEntry]) -> AssetVersion:
    """Build a version from walker entries, including only empty directories."""
    # CPython generates both normalize() and str.casefold() from the same UCD.
    if sys.implementation.name != "cpython" or unicodedata.unidata_version != _PATH_UNICODE_VERSION:
        raise AssetError("unsupported_unicode_version")
    if not _SKILL_NAME.fullmatch(root_name) or len(root_name) > 64:
        raise AssetError("invalid_skill")
    entries = []
    spellings: dict[tuple[str, ...], str] = {}
    explicit = set()
    ancestors = set()
    skill = None
    for node in tree:
        parts = _components(node.path)
        folded: tuple[str, ...] = ()
        for part in parts:
            folded += (unicodedata.normalize("NFC", part.casefold()),)
            if spellings.setdefault(folded, part) != part:
                raise AssetError("path_collision")
        if folded in explicit:
            raise AssetError("path_collision")
        explicit.add(folded)
        ancestors.update(folded[:end] for end in range(1, len(folded)))
        if node.kind not in {"file", "dir"}:
            raise AssetError("unsupported_node")
        if not node.complete:
            raise AssetError("incomplete_read")
        entry = {"path": node.path, "type": node.kind}
        if node.kind == "file":
            entry.update(executable=node.executable, size=len(node.data), digest=sha256(node.data))
            if node.path == "SKILL.md":
                skill = node.data
        entries.append(entry)
    if explicit & ancestors:
        raise AssetError("path_collision")
    if skill is None:
        raise AssetError("invalid_skill")
    _skill_metadata(root_name, skill)
    entries.sort(key=lambda entry: entry["path"].encode("utf-8"))
    manifest = {"protocol": SKILL_PROTOCOL, "profile": DIRECTORY, "entries": entries}
    capture = jcs_bytes({"root_name": root_name, "version_digest": sha256(jcs_bytes(manifest))})
    return AssetVersion(manifest, capture)


def restore_directory(
    version: AssetVersion, blobs: dict[str, bytes]
) -> tuple[str, list[TreeEntry]]:
    """Restore a validated tree after checking every referenced blob."""
    tree = []
    for entry in version.manifest["entries"]:
        if entry["type"] == "dir":
            tree.append(TreeEntry(entry["path"], "dir"))
            continue
        digest = entry["digest"]
        data = blobs.get(digest)
        if data is None or len(data) != entry["size"] or sha256(data) != digest:
            raise AssetError("invalid_blob")
        tree.append(TreeEntry(entry["path"], "file", data, entry["executable"]))
    root_name = _read_json(version.capture)["root_name"]
    if directory_version(root_name, tree) != version:
        raise AssetError("invalid_capture")
    return root_name, tree


def _resolve_pointer(definition: dict, pointer: str) -> object:
    if re.fullmatch(r"(?:/(?:[^~/]|~[01])*)*", pointer) is None:
        raise AssetError("invalid_pointer")
    value: object = definition
    if pointer == "":
        return value
    for raw_token in pointer.split("/")[1:]:
        token = raw_token.replace("~1", "/").replace("~0", "~")
        try:
            if isinstance(value, dict):
                value = value[token]
            elif isinstance(value, list) and re.fullmatch(r"0|[1-9][0-9]*", token):
                value = value[int(token)]
            else:
                raise AssetError("invalid_pointer")
        except (KeyError, IndexError) as error:
            raise AssetError("invalid_pointer") from error
    return value


def _json_nodes(value: object, pointer: str) -> Iterator[tuple[str, object]]:
    yield pointer, value
    if isinstance(value, list):
        for index, child in enumerate(value):
            yield from _json_nodes(child, f"{pointer}/{index}")
    elif isinstance(value, dict):
        for key, child in value.items():
            token = key.replace("~", "~0").replace("/", "~1")
            yield from _json_nodes(child, f"{pointer}/{token}")


def _langfuse_refs(prompt: object) -> list[tuple[str, str]]:
    return [
        (pointer, match.group())
        for pointer, value in _json_nodes(prompt, "/prompt")
        if isinstance(value, str)
        for match in _LANGFUSE_TAG.finditer(value)
    ]


def _hub_refs(definition: dict) -> list[tuple[str, str]]:
    refs = []
    for pointer, value in _json_nodes(definition, ""):
        if isinstance(value, dict) and _HUB_REF in value:
            selector = value[_HUB_REF]
            if len(value) != 1 or not isinstance(selector, str) or not selector:
                raise AssetError("invalid_hub_reference")
            refs.append((f"{pointer}/{_HUB_REF}", selector))
    return refs


def resolve_hub_commit(selector: str, commits: list[str]) -> str:
    """Resolve a hexadecimal selector against a repository's full commit IDs."""
    if not re.fullmatch(r"[0-9a-f]{1,64}", selector):
        raise AssetError("invalid_commit")
    matches = {
        commit for commit in commits if _SHA256.fullmatch(commit) and commit.startswith(selector)
    }
    if len(matches) > 1:
        raise AssetError("ambiguous_commit")
    if not matches:
        raise AssetError("unresolved_commit")
    return matches.pop()


def hub_constructors_known(value: object, known: set[tuple[str, ...]]) -> bool:
    """Check constructor IDs against a projection's allowlist without loading them."""
    if isinstance(value, list):
        return all(hub_constructors_known(item, known) for item in value)
    if isinstance(value, dict):
        if value.get("type") == "constructor":
            identifier = value.get("id")
            if (
                not isinstance(identifier, list)
                or not all(isinstance(part, str) for part in identifier)
                or tuple(identifier) not in known
            ):
                return False
        return all(hub_constructors_known(item, known) for item in value.values())
    return True


def restore_json_capture(raw: bytes, capture_digest: str) -> bytes:
    if sha256(raw) != capture_digest:
        raise AssetError("invalid_capture")
    return raw


def prompt_version(profile: str, raw: bytes, deps: list[dict]) -> AssetVersion:
    record = _read_json(raw)
    if profile == LANGFUSE:
        if record.get("resolutionGraph") is not None:
            raise AssetError("resolved_export")
        prompt_type = record.get("type")
        prompt = record.get("prompt")
        if not (
            (prompt_type == "text" and isinstance(prompt, str))
            or (
                prompt_type == "chat"
                and isinstance(prompt, list)
                and all(isinstance(message, dict) for message in prompt)
            )
        ):
            raise AssetError("invalid_prompt")
        revision = record.get("version")
        if type(revision) is not int or revision < 1:
            raise AssetError("invalid_revision")
        definition = {key: value for key, value in record.items() if key not in _LANGFUSE_TRANSPORT}
        unknown = set(definition) - _LANGFUSE_CONTENT
        refs = _langfuse_refs(prompt)
    elif profile == HUB:
        commit = record.get("commit_hash")
        if not isinstance(commit, str) or not _SHA256.fullmatch(commit):
            raise AssetError("invalid_commit")
        definition = record.get("manifest")
        if not isinstance(definition, dict):
            raise AssetError("invalid_prompt")
        unknown = set(record) - _HUB_TRANSPORT - {"manifest"}
        refs = _hub_refs(definition)
    else:
        raise AssetError("invalid_profile")

    for dep in deps:
        if (
            dep.keys() != {"pointer", "requested_ref", "version_digest"}
            or not isinstance(dep["pointer"], str)
            or not isinstance(dep["requested_ref"], str)
            or not dep["requested_ref"]
            or not isinstance(dep["version_digest"], str)
            or not _DIGEST.fullmatch(dep["version_digest"])
        ):
            raise AssetError("invalid_dependency")
        if profile == LANGFUSE:
            target = _resolve_pointer(definition, dep["pointer"])
            if not isinstance(target, str) or dep["requested_ref"] not in target:
                raise AssetError("invalid_dependency")
    ordered_deps = sorted(deps, key=lambda dep: dep["pointer"].encode("utf-8"))
    expected = sorted(refs, key=lambda ref: ref[0].encode("utf-8"))
    actual = [(dep["pointer"], dep["requested_ref"]) for dep in ordered_deps]
    if profile == HUB and (len(set(actual)) != len(actual) or set(actual) - set(expected)):
        raise AssetError("invalid_dependency")
    if actual != expected:
        raise AssetError("unresolved_dependency")

    manifest = {
        "protocol": PROMPT_PROTOCOL,
        "profile": profile,
        "definition": definition,
        "deps": ordered_deps,
    }
    return AssetVersion(manifest, raw, tuple(sorted(unknown)))


def dependency_closure(digest: str, manifests: dict[str, dict], revoked: set[str]) -> list[str]:
    """Return a sorted set of transitive dependencies for an eligible version."""
    active = set()
    checked = set()

    def visit(current: str) -> None:
        if current in active:
            raise AssetError("dependency_cycle")
        if current in checked:
            return
        if current in revoked:
            raise AssetError("revoked_version")
        if current not in manifests:
            raise AssetError("missing_dependency")
        active.add(current)
        for pin in manifests[current].get("deps", []):
            visit(pin["version_digest"])
        active.remove(current)
        checked.add(current)

    visit(digest)
    return sorted(checked - {digest})


class AssetHistory:
    """Replay typed events against verified content, capture findings and decisions.

    Supply capture findings from the adapter, keyed by version digest then
    capture digest, with the findings known at the replay position.
    """

    def __init__(
        self,
        workspace_id: str,
        asset_id: str,
        manifests: dict,
        decisions: dict,
        *,
        capture_findings: dict[str, dict[str, tuple[str, ...]]] | None = None,
    ):
        self.workspace_id = workspace_id
        self.asset_id = asset_id
        self.manifests = manifests
        self.decisions = decisions
        self.events: dict[str, bytes] = {}
        self.event_bodies: dict[str, bytes] = {}
        self.capture_findings = capture_findings if capture_findings is not None else {}
        self.reviewed_fields: set[tuple[str, str | None, str]] = set()
        self.latest = None
        self.captures: dict[tuple, tuple[str, set[bytes]]] = {}
        self.external_revisions: dict[tuple[bytes, str], str] = {}
        self.versions: set[str] = set()
        self.revoked: set[str] = set()
        self.successors: dict[str, set[str]] = {}
        self.heads: dict[str, tuple[str, str, str]] = {}
        self.previous_heads: dict[str, set[str]] = {}

    def apply(
        self, event: dict, *, content_verified: bool = True, withdrawn: frozenset[str] = frozenset()
    ) -> str:
        event_id = event["event_id"]
        encoded = jcs_bytes(event)
        if event_id in self.event_bodies:
            if encoded != self.event_bodies[event_id]:
                raise AssetError("event_id_conflict")
            return "noop"
        if event["expected_revision"] != len(self.events):
            raise AssetError("stale_revision")

        kind = event["event"]
        if kind == "imported":
            digest = event["version_digest"]
            source = event["source"]
            locator = jcs_bytes(
                {
                    key: value
                    for key, value in source["locator"].items()
                    if key != "external_revision"
                }
            )
            origin = (source["adapter"], locator, source["revision"])
            admitted_digest, captures = self.captures.get(origin, (digest, set()))
            if admitted_digest != digest:
                raise AssetError("source_conflict")
            external = source["locator"].get("external_revision")
            if source["adapter"] == DIRECTORY and source["revision"] != digest:
                raise AssetError("invalid_revision")
            if (
                external is not None
                and self.external_revisions.get((locator, external), digest) != digest
            ):
                raise AssetError("source_conflict")
            observation = jcs_bytes(source)
            if observation in captures:
                self.event_bodies[event_id] = encoded
                return "noop"
            if not content_verified or digest not in self.manifests:
                raise AssetError("unverified_content")
            self.versions.add(digest)
            self.captures[origin] = (digest, captures | {observation})
            if external is not None:
                self.external_revisions[locator, external] = digest
            self.latest = digest
        elif kind == "supersedes":
            old, new = event["old_version_digest"], event["new_version_digest"]
            self._require_admitted(old, new)
            remaining = [new]
            seen = set()
            while remaining:
                current = remaining.pop()
                if current == old:
                    raise AssetError("supersession_cycle")
                if current not in seen:
                    seen.add(current)
                    remaining.extend(self.successors.get(current, ()))
            self.successors.setdefault(old, set()).add(new)
        elif kind == "label_set":
            self._set_production(event, withdrawn)
        elif kind == "revoke":
            digest = event["version_digest"]
            self._require_admitted(digest)
            self.revoked.add(digest)
        else:
            raise AssetError("invalid_event")

        self.events[event_id] = encoded
        self.event_bodies[event_id] = encoded
        return "appended"

    def record_review(self, digest: str, field: str, *, capture_digest: str | None = None) -> None:
        """Supply a verified review record at its position in replay."""
        self.reviewed_fields.add((digest, capture_digest, field))

    def _activation_dependencies(self, digest: str) -> list[str]:
        deps = dependency_closure(digest, self.manifests, self.revoked)
        for current in [digest, *deps]:
            manifest = self.manifests[current]
            if manifest["profile"] == LANGFUSE:
                for field in set(manifest["definition"]) - _LANGFUSE_CONTENT:
                    if (current, None, field) not in self.reviewed_fields:
                        raise AssetError("pending_review")
            for capture, fields in self.capture_findings.get(current, {}).items():
                for field in fields:
                    if (current, capture, field) not in self.reviewed_fields:
                        raise AssetError("pending_review")
        return deps

    def _require_admitted(self, *digests: str) -> None:
        if any(digest not in self.versions for digest in digests):
            raise AssetError("unadmitted_version")

    def _set_production(self, event: dict, withdrawn: frozenset[str]) -> None:
        environment = event["environment"]
        digest = event["new_version_digest"]
        self._require_admitted(digest)
        previous, _, _ = self.heads.get(environment, (None, None, None))
        if previous != event["old_version_digest"]:
            raise AssetError("stale_label")
        deps = self._activation_dependencies(digest)
        decision_ref = event["decision_ref"]
        if decision_ref in withdrawn:
            raise AssetError("withdrawn_decision")
        revision = event["decision_revision"]
        decision = self.decisions.get((decision_ref, revision), {})
        if event["label"] != "production" or decision.get("scope") != {
            "workspace_id": self.workspace_id,
            "asset_id": self.asset_id,
            "version_digest": digest,
            "dependencies": deps,
            "environment": environment,
            "label": "production",
        }:
            raise AssetError("decision_mismatch")
        action = decision["action"]
        previous_heads = self.previous_heads.get(environment, set())
        if action != "promote" and (action != "rollback" or digest not in previous_heads):
            raise AssetError("invalid_action")
        self.heads[environment] = (digest, decision_ref, revision)
        self.previous_heads[environment] = previous_heads | {digest}

    def production(self, environment: str, withdrawn: set[str]) -> dict | None:
        if environment not in self.heads:
            return None
        digest, decision_ref, revision = self.heads[environment]
        if decision_ref in withdrawn:
            return None
        try:
            self._activation_dependencies(digest)
        except AssetError:
            return None
        return {
            "version_digest": digest,
            "decision_ref": decision_ref,
            **self.decisions[(decision_ref, revision)]["ratification"],
        }
