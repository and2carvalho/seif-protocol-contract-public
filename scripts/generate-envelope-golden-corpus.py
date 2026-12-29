#!/usr/bin/env python3
"""Generate the SEIF-ENVELOPE-v1 SCOPE_V3 golden parity corpus.

Reference implementation (source of truth):
    src/seif_protocol_contract/envelope_v1.py

Spec:
    docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md

Layout:
    tests/fixtures/envelope/manifest.json
    tests/fixtures/envelope/fixtures/<NNN>-<slug>.json
    tests/fixtures/envelope/inputs/<NNN>-<slug>.seif

This generator imports the live envelope_v1 module — it does NOT re-implement
canonicalization. Any drift between this script's output and envelope_v1.py is
a bug in the generator, not the algorithm.
"""

from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from seif_protocol_contract.envelope_v1 import (  # noqa: E402
    calculate_envelope_fingerprint,
    emit_envelope,
)

CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "envelope"
FIXTURES_DIR = CORPUS_DIR / "fixtures"
INPUTS_DIR = CORPUS_DIR / "inputs"

SPEC_VERSION = "envelope-v1"
SCOPE = "SCOPE_V3"


def _emit_seif_scrambled_frontmatter(
    frontmatter: dict,
    body: dict,
    key_order: list[str],
) -> str:
    """Build a valid .seif with frontmatter keys in arbitrary order (parse + hash test)."""
    lines = ["---"]
    for key in key_order:
        if key not in frontmatter:
            continue
        val = frontmatter[key]
        if isinstance(val, bool):
            lines.append(f"{key}: {'true' if val else 'false'}")
        elif isinstance(val, str) and "\n" in val:
            lines.append(f"{key}: |")
            for part in val.split("\n"):
                lines.append(f" {part}")
        elif isinstance(val, str):
            lines.append(f"{key}: {val}")
        else:
            lines.append(f"{key}: {json.dumps(val, ensure_ascii=False)}")
    lines.append("---")
    body_json = json.dumps(body, ensure_ascii=False)
    lines.append(body_json)
    return "\n".join(lines) + "\n"


def _emit_envelope_preserving_routing_body(
    frontmatter: dict,
    body: dict,
) -> str:
    """Emit a raw input that exercises migration of body routing keys."""
    canonical_empty = emit_envelope(frontmatter, {})
    frontmatter_text, _, _ = canonical_empty.rpartition("\n---\n")
    body_json = json.dumps(body, ensure_ascii=False, separators=(",", ":"), sort_keys=True)
    return f"{frontmatter_text}\n---\n{body_json}\n"


CASES: list[dict] = [
    {
        "slug": "001-minimal-public",
        "description": "Minimal required frontmatter, empty body, PUBLIC classification",
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "classification": "PUBLIC",
            "instruction": "Golden corpus fixture: minimal envelope.",
        },
        "body": {},
    },
    {
        "slug": "002-minimal-internal",
        "description": "Minimal envelope with INTERNAL classification",
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "classification": "INTERNAL",
            "instruction": "Golden corpus fixture: internal minimal.",
        },
        "body": {},
    },
    {
        "slug": "003-ascii-body",
        "description": "ASCII-only strings in JSON body",
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "classification": "PUBLIC",
            "instruction": "Golden corpus fixture: ASCII body payload.",
        },
        "body": {
            "title": "Hello SEIF",
            "status": "DRAFT",
            "tags": ["alpha", "beta"],
        },
        "preserve_routing_body": True,
    },
    {
        "slug": "004-unicode-emoji",
        "description": "Multi-byte UTF-8 emoji in instruction and body",
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "classification": "PUBLIC",
            "instruction": "Fixture with emoji 🎯🔒 in instruction.",
        },
        "body": {
            "note": "Status: ✅ done, pending 🚀",
            "emoji_key": "🎯",
        },
    },
    {
        "slug": "005-unicode-cjk",
        "description": "CJK characters in frontmatter and body",
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "classification": "INTERNAL",
            "instruction": "中文指令：模块说明。",
        },
        "body": {
            "summary": "日本語テスト",
            "han": "漢字",
        },
    },
    {
        "slug": "006-unicode-diacritics-pt",
        "description": "Portuguese diacritics (ã, ç, õ, á)",
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "classification": "INTERNAL",
            "instruction": "Instrução com acentuação: ação, coração, informação.",
        },
        "body": {
            "autor": "André Carvalho",
            "cidade": "São Paulo",
            "descricao": "Configuração válida para canonização.",
        },
    },
    {
        "slug": "007-multiline-instruction",
        "description": "Multiline instruction emitted as YAML block literal (|)",
        "frontmatter": {
            "protocol": "SEIF-DECISION-v1",
            "classification": "INTERNAL",
            "instruction": (
                "Line one of the contract.\n"
                "Line two with details.\n"
                "Line three: final."
            ),
        },
        "body": {"status": "RATIFIED"},
        "preserve_routing_body": True,
    },
    {
        "slug": "008-nested-body",
        "description": "Deeply nested JSON body objects and arrays",
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "classification": "INTERNAL",
            "instruction": "Golden corpus fixture: nested body.",
        },
        "body": {
            "config": {
                "nested": {
                    "depth": 3,
                    "flags": {"enabled": True, "count": 42},
                },
                "items": [{"id": 1}, {"id": 2, "name": "b"}],
            },
            "version": 1,
        },
    },
    {
        "slug": "009-keys-out-of-order-volatile",
        "description": (
            "Frontmatter keys written out of canonical order; volatile fields present "
            "(must not affect fingerprint)"
        ),
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "module_id": "mod-golden-009",
            "classification": "INTERNAL",
            "instruction": "Scrambled key order input.",
            "integrity_hash": "deadbeef",
            "generated_at": "2026-05-23T00:00:00Z",
            "signature": {"alg": "Ed25519", "value": "abc"},
        },
        "body": {"payload": "stable"},
        "scrambled_key_order": [
            "instruction",
            "integrity_hash",
            "classification",
            "generated_at",
            "protocol",
            "module_id",
            "signature",
        ],
    },
    {
        "slug": "010-classification-confidential",
        "description": "CONFIDENTIAL classification level",
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "classification": "CONFIDENTIAL",
            "instruction": "Golden corpus fixture: confidential envelope.",
        },
        "body": {"secret_note": "not for public export"},
    },
    {
        "slug": "011-decay-exempt-true",
        "description": "decay_exempt present and true",
        "frontmatter": {
            "protocol": "SEIF-DECISION-v1",
            "classification": "INTERNAL",
            "decay_exempt": True,
            "instruction": "Decision module exempt from decay.",
        },
        "body": {"decided_at": "2026-05-23"},
    },
    {
        "slug": "012-decay-exempt-absent",
        "description": "decay_exempt key omitted from frontmatter",
        "frontmatter": {
            "protocol": "SEIF-MODULE-v2",
            "classification": "PUBLIC",
            "instruction": "Standard module without decay_exempt.",
        },
        "body": {"status": "ACTIVE"},
        "preserve_routing_body": True,
    },
]


def main() -> int:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    INPUTS_DIR.mkdir(parents=True, exist_ok=True)

    fixture_names: list[str] = []

    for case in CASES:
        slug = case["slug"]
        fm = case["frontmatter"]
        body = case["body"]

        if "scrambled_key_order" in case:
            seif_text = _emit_seif_scrambled_frontmatter(
                fm, body, case["scrambled_key_order"]
            )
        elif case.get("preserve_routing_body"):
            seif_text = _emit_envelope_preserving_routing_body(fm, body)
        else:
            seif_text = emit_envelope(fm, body)

        canonical_hash = calculate_envelope_fingerprint(fm, body)

        input_path = INPUTS_DIR / f"{slug}.seif"
        input_path.write_text(seif_text, encoding="utf-8")

        fixture_doc = {
            "name": slug,
            "description": case["description"],
            "input_file": f"{slug}.seif",
            "expected": {
                "scope": SCOPE,
                "canonical_hash": canonical_hash,
            },
        }
        fixture_path = FIXTURES_DIR / f"{slug}.json"
        fixture_path.write_text(
            json.dumps(fixture_doc, indent=2, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        fixture_names.append(fixture_path.name)
        print(f"  {slug}: {canonical_hash}")

    manifest = {
        "spec_version": SPEC_VERSION,
        "scope": SCOPE,
        "reference_module": "seif_protocol_contract.envelope_v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fixtures": fixture_names,
    }
    (CORPUS_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )
    print(f"\nWrote {len(fixture_names)} fixtures to {CORPUS_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
