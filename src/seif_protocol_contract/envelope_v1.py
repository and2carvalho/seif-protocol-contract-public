"""SEIF envelope reference canonicalization, driven by the vendored schema bundle."""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from importlib.resources import files
from pathlib import Path
from typing import Any

_BUNDLE_ROOT = files("seif_protocol_contract").joinpath(
    "_vendor", "seif_schema_bundle"
)
_CANONICALIZATION = json.loads(
    _BUNDLE_ROOT.joinpath("canonicalization.json").read_text(encoding="utf-8")
)

HASH_SCOPE = str(_CANONICALIZATION["hash_scope"])
SCOPE_V3 = HASH_SCOPE
VOLATILE_FRONTMATTER_KEYS = frozenset(_CANONICALIZATION["volatile_keys"])
ROUTING_BODY_KEYS = frozenset(_CANONICALIZATION["routing_body_keys"])
FRONTMATTER_KEY_ORDER = tuple(_CANONICALIZATION["frontmatter_key_order"])
REQUIRED_FRONTMATTER = frozenset(_CANONICALIZATION["required_frontmatter"])
BODY_ENCODINGS = frozenset(_CANONICALIZATION["body_encodings"])
DEFAULT_BODY_ENCODING = str(_CANONICALIZATION["default_body_encoding"])
EMIT_DEFAULT_CONTENT_TYPE = bool(_CANONICALIZATION["emit_default_content_type"])
MARKDOWN_BODY_MODE = str(_CANONICALIZATION["markdown_body_mode"])
if MARKDOWN_BODY_MODE != "raw_verbatim":
    raise RuntimeError(f"unsupported markdown_body_mode: {MARKDOWN_BODY_MODE!r}")

MARKDOWN_BODY_KEY = "__markdown_body__"


def is_markdown_content_type(fm: dict[str, Any]) -> bool:
    """Return whether the bundle-selected body encoding is raw markdown."""
    return str(fm.get("content_type", DEFAULT_BODY_ENCODING)) == "text/markdown"


class EnvelopeFormatError(ValueError):
    """Raised when bytes are not valid SEIF-ENVELOPE-v1."""


@dataclass(frozen=True)
class SeifEnvelope:
    frontmatter: dict[str, Any]
    body: dict[str, Any]

    @property
    def protocol(self) -> str:
        return str(self.frontmatter.get("protocol", ""))

    @property
    def instruction(self) -> str:
        return str(self.frontmatter.get("instruction", ""))



def split_envelope_text(text: str) -> tuple[str, str]:
    raw = text.lstrip("\ufeff")
    if not raw.startswith("---"):
        raise EnvelopeFormatError(
            "SEIF-ENVELOPE-v1 required: file must begin with YAML frontmatter (---)"
        )
    rest = raw[3:]
    if rest.startswith("\r\n"):
        rest = rest[2:]
    elif rest.startswith("\n"):
        rest = rest[1:]
    end = rest.find("\n---")
    if end == -1:
        raise EnvelopeFormatError("SEIF-ENVELOPE-v1: missing closing --- delimiter")
    fm = rest[:end]
    body = rest[end + 4 :]
    if body.startswith("\r\n"):
        body = body[2:]
    elif body.startswith("\n"):
        body = body[1:]
    body = body.strip()
    if not body:
        raise EnvelopeFormatError("SEIF-ENVELOPE-v1: empty JSON body")
    return fm, body


def _parse_scalar_block(lines: list[str], start: int) -> tuple[str, Any, int]:
    line = lines[start]
    if ":" not in line:
        raise EnvelopeFormatError(f"invalid frontmatter line: {line!r}")
    key, rest = line.split(":", 1)
    key = key.strip()
    rest = rest.strip()
    if rest == "|":
        block: list[str] = []
        i = start + 1
        while i < len(lines):
            ln = lines[i]
            if ln and not ln.startswith(" ") and not ln.startswith("\t"):
                break
            block.append(ln[1:] if ln.startswith(" ") else ln)
            i += 1
        return key, "\n".join(block).rstrip("\n"), i
    if rest in ('""', "''"):
        return key, "", start + 1
    if (rest.startswith('"') and rest.endswith('"')) or (
        rest.startswith("'") and rest.endswith("'")
    ):
        return key, rest[1:-1], start + 1
    if rest.startswith(("{", "[")):
        try:
            return key, json.loads(rest), start + 1
        except json.JSONDecodeError:
            pass
    if rest.lower() in ("true", "false"):
        return key, rest.lower() == "true", start + 1
    return key, rest, start + 1


def parse_frontmatter_yaml(fm_text: str) -> dict[str, Any]:
    out: dict[str, Any] = {}
    lines = fm_text.splitlines()
    i = 0
    while i < len(lines):
        line = lines[i]
        if not line.strip() or line.strip().startswith("#"):
            i += 1
            continue
        key, val, i = _parse_scalar_block(lines, i)
        out[key] = val
    return out


def parse_envelope(text: str) -> SeifEnvelope:
    fm_text, body_text = split_envelope_text(text)
    frontmatter = parse_frontmatter_yaml(fm_text)
    # SEIF-ENVELOPE-v1.1: a text/markdown envelope keeps its body verbatim.
    if is_markdown_content_type(frontmatter):
        env = SeifEnvelope(frontmatter=frontmatter, body={MARKDOWN_BODY_KEY: body_text})
        validate_envelope(env)
        return env
    try:
        body = json.loads(body_text)
    except json.JSONDecodeError as exc:
        raise EnvelopeFormatError(f"invalid JSON body: {exc}") from exc
    if not isinstance(body, dict):
        raise EnvelopeFormatError("JSON body must be an object")
    env = SeifEnvelope(frontmatter=frontmatter, body=body)
    validate_envelope(env)
    return env


def _yaml_quote(s: str) -> str | None:
    if "\n" in s or s.startswith(("{", "[", '"')):
        return None
    if re.match(r"^[a-zA-Z0-9_./@-]+$", s):
        return s
    escaped = s.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _emit_frontmatter_yaml(fm: dict[str, Any]) -> str:
    if (
        not EMIT_DEFAULT_CONTENT_TYPE
        and fm.get("content_type") == DEFAULT_BODY_ENCODING
    ):
        fm = {k: v for k, v in fm.items() if k != "content_type"}
    keys = [k for k in FRONTMATTER_KEY_ORDER if k in fm]
    keys += sorted(k for k in fm if k not in FRONTMATTER_KEY_ORDER)
    lines: list[str] = []
    for key in keys:
        val = fm[key]
        if isinstance(val, bool):
            lines.append(f"{key}: {'true' if val else 'false'}")
        elif isinstance(val, str) and "\n" in val:
            lines.append(f"{key}: |")
            for part in val.split("\n"):
                lines.append(f" {part}")
        elif isinstance(val, str):
            q = _yaml_quote(val)
            lines.append(f"{key}: {q if q is not None else json.dumps(val)}")
        elif isinstance(val, dict):
            lines.append(f"{key}: {json.dumps(val, ensure_ascii=False)}")
        elif isinstance(val, (list, tuple)):
            # SEIF-ENVELOPE-v1.1: array frontmatter values (memo
            # constrained_by/depends_on/supersedes) emit as compact inline JSON,
            # byte-matching the Go marshalNoHTMLEscape output.
            lines.append(
                f"{key}: {json.dumps(list(val), ensure_ascii=False, separators=(',', ':'))}"
            )
        else:
            lines.append(f"{key}: {val}")
    return "\n".join(lines)


def emit_envelope(frontmatter: dict[str, Any], body: dict[str, Any]) -> str:
    # SEIF-ENVELOPE-v1.1: markdown bodies are emitted verbatim after frontmatter.
    if is_markdown_content_type(frontmatter):
        validate_envelope(SeifEnvelope(frontmatter=frontmatter, body={}))
        fm_yaml = _emit_frontmatter_yaml(frontmatter)
        md = str(body.get(MARKDOWN_BODY_KEY, ""))
        return f"---\n{fm_yaml}\n---\n{md}\n"
    clean_body = {k: v for k, v in body.items() if k not in ROUTING_BODY_KEYS}
    validate_envelope(SeifEnvelope(frontmatter=frontmatter, body=clean_body))
    fm_yaml = _emit_frontmatter_yaml(frontmatter)
    body_json = json.dumps(
        clean_body, separators=(",", ":"), sort_keys=True, ensure_ascii=False
    )
    return f"---\n{fm_yaml}\n---\n{body_json}\n"


def validate_envelope(env: SeifEnvelope) -> None:
    missing = REQUIRED_FRONTMATTER - set(env.frontmatter)
    if missing:
        raise EnvelopeFormatError(
            f"missing required frontmatter field(s): {', '.join(sorted(missing))}"
        )
    body_encoding = str(env.frontmatter.get("content_type", DEFAULT_BODY_ENCODING))
    if body_encoding not in BODY_ENCODINGS:
        raise EnvelopeFormatError(
            f"unsupported content_type {body_encoding!r}; expected one of "
            f"{sorted(BODY_ENCODINGS)}"
        )
    # Migration lift: promote body routing keys into frontmatter (FM wins).
    for key in list(env.body):
        if key not in ROUTING_BODY_KEYS:
            continue
        if key not in env.frontmatter:
            env.frontmatter[key] = env.body[key]
        del env.body[key]


def canonical_envelope_bytes(
    frontmatter: dict[str, Any],
    body: dict[str, Any],
    *,
    for_hash: bool = True,
) -> bytes:
    fm = dict(frontmatter)
    if for_hash:
        for k in VOLATILE_FRONTMATTER_KEYS:
            fm.pop(k, None)
    # SEIF-ENVELOPE-v1.1: markdown bodies hash over the raw markdown, not JSON.
    if is_markdown_content_type(frontmatter):
        fm_yaml = _emit_frontmatter_yaml(fm)
        md = str(body.get(MARKDOWN_BODY_KEY, ""))
        return (fm_yaml + "\n---\n" + md).encode("utf-8")
    clean_body = {k: v for k, v in body.items() if k not in ROUTING_BODY_KEYS}
    fm_yaml = _emit_frontmatter_yaml(fm)
    body_json = json.dumps(
        clean_body, separators=(",", ":"), sort_keys=True, ensure_ascii=False
    )
    return (fm_yaml + "\n---\n" + body_json).encode("utf-8")


def calculate_envelope_fingerprint(
    frontmatter: dict[str, Any],
    body: dict[str, Any],
) -> str:
    return hashlib.sha256(
        canonical_envelope_bytes(frontmatter, body, for_hash=True)
    ).hexdigest()


def parse_envelope_file(path: str | Path) -> SeifEnvelope:
    return parse_envelope(Path(path).read_text(encoding="utf-8"))



