#!/usr/bin/env python3
"""Generate SEIF-OBJECTMODEL-PARITY-v1-draft.json by running the Python
reference fingerprint functions over a fixed input set.

This is the GENERATOR. The parity tests live in:
  - seif-protocol-contract/tests/test_objectmodel_parity.py (Python regression guard)
  - seif-cli/internal/objectmodel/fingerprint_test.go      (Go parity assertion)

The corpus is the single source of truth: a Go-side hash that disagrees with
expected_sha256 is the canonical signal that the Go port has drifted from
the Python reference (or vice versa).

Brief: c273 Wave 11 §A (corpus-first, owner-gated).
"""
from __future__ import annotations

import base64
import hashlib
import json
import sys
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent  # seif-protocol-contract/
CORPUS_OUT = REPO_ROOT / "corpus" / "SEIF-OBJECTMODEL-PARITY-v1-draft.json"
PROTOCOL_ID = "SEIF-OBJECTMODEL-PARITY-v1-draft"

# Find the seif Python reference impl. The umbrella layout has it at
# `<umbrella>/seif/src/seif/core/...`; walk up from this script and try each
# parent. Fall back to a known absolute path for the canonical dev host.
_SEIF_CANDIDATES = [
    REPO_ROOT.parent / "seif" / "src",
    Path("/workspace/seif-projects/seif/src"),
]
for src in _SEIF_CANDIDATES:
    if (src / "seif" / "core" / "fingerprint.py").exists():
        sys.path.insert(0, str(src))
        break
else:  # pragma: no cover — only reached when run outside the umbrella
    sys.stderr.write(
        f"FATAL: seif reference not resolvable. Tried: "
        f"{', '.join(str(p) for p in _SEIF_CANDIDATES)}\n"
    )
    sys.exit(2)

from seif.core.fingerprint import (  # noqa: E402
    SCOPE_V2,
    calculate_fingerprint,
)
from seif.core.envelope_impl import (  # noqa: E402
    calculate_envelope_fingerprint,
    canonical_envelope_bytes,
    emit_envelope,
)

# Scope-version sentinels emitted into each fixture; consumers branch on these.
SCOPE_SCOPE_V2_JSON = "SCOPE_V2_json_dict"
SCOPE_SCOPE_V3_ENVELOPE = "SCOPE_V3_envelope"
SCOPE_RAW_BLOB = "raw_sha256_blob"
SCOPE_RAW_BLOB_ENGINE = "raw_sha256_blob_engine_wire_seif"


def b64(b: bytes) -> str:
    return base64.b64encode(b).decode("ascii")


def fp_json_v2(data: dict) -> tuple[bytes, str]:
    """Return (canonical_bytes, hex_sha256) for SCOPE_V2."""
    clean = {k: v for k, v in data.items()
             if k not in {"fingerprint", "integrity_hash", "signature"}}
    raw = json.dumps(clean, separators=(",", ":"), sort_keys=True,
                     ensure_ascii=False).encode("utf-8")
    h = calculate_fingerprint(data, scope=SCOPE_V2)
    assert hashlib.sha256(raw).hexdigest() == h, (
        "generator drift: my canonical bytes do not match calculate_fingerprint")
    return raw, h


def fp_envelope_v3(fm: dict, body: dict) -> tuple[bytes, str]:
    canonical = canonical_envelope_bytes(fm, body, for_hash=True)
    h = calculate_envelope_fingerprint(fm, body)
    assert hashlib.sha256(canonical).hexdigest() == h, (
        "generator drift: my envelope canonical bytes do not match reference")
    return canonical, h


def fp_raw(raw_bytes: bytes) -> str:
    return hashlib.sha256(raw_bytes).hexdigest()


FIXTURES: list[dict] = []


def add_v2_json(name: str, data: dict, comment: str) -> None:
    """Add a SCOPE_V2 JSON-dict fixture.

    input_bytes_b64 holds the raw file bytes (pretty-printed source) so the
    consumer test starts from realistic disk shape. The consumer decodes,
    then re-hashes via SCOPE_V2 — the hash is over the canonical re-serialization,
    NOT the pretty source.
    """
    file_bytes = json.dumps(data, indent=2, ensure_ascii=False).encode("utf-8")
    _, expected = fp_json_v2(data)
    FIXTURES.append({
        "name": name,
        "fingerprint_scope": SCOPE_SCOPE_V2_JSON,
        "input_bytes_b64": b64(file_bytes),
        "expected_sha256": expected,
        "_comment": comment,
    })


def add_v3_envelope(name: str, fm: dict, body: dict, comment: str) -> None:
    """Add a SCOPE_V3 SEIF-ENVELOPE-v1 fixture.

    input_bytes_b64 is the FULL on-disk envelope (`---\\nYAML\\n---\\nJSON\\n`).
    Consumer parses it back into (frontmatter, body) and re-hashes via SCOPE_V3.
    """
    file_text = emit_envelope(fm, body)
    file_bytes = file_text.encode("utf-8")
    _, expected = fp_envelope_v3(fm, body)
    FIXTURES.append({
        "name": name,
        "fingerprint_scope": SCOPE_SCOPE_V3_ENVELOPE,
        "input_bytes_b64": b64(file_bytes),
        "expected_sha256": expected,
        "_comment": comment,
    })


def add_raw_blob(name: str, raw_bytes: bytes, comment: str,
                 scope: str = SCOPE_RAW_BLOB) -> None:
    expected = fp_raw(raw_bytes)
    FIXTURES.append({
        "name": name,
        "fingerprint_scope": scope,
        "input_bytes_b64": b64(raw_bytes),
        "expected_sha256": expected,
        "_comment": comment,
    })


# 1. Minimal SEIF-ENVELOPE-v1
add_v3_envelope(
    "01-envelope-minimal",
    fm={
        "protocol": "SEIF-MODULE-v1",
        "classification": "INTERNAL",
        "instruction": "minimal module for parity testing",
    },
    body={"hello": "world"},
    comment=(
        "Minimal valid SEIF-ENVELOPE-v1: required frontmatter (protocol, "
        "classification, instruction) + trivial body. Exercises the baseline "
        "SCOPE_V3 canonicalization."
    ),
)

# 2. SEIF-EVIDENCE-v1 engine wire JSON inside a .seif path (raw blob branch)
EVIDENCE_DATA = {
    "protocol": "SEIF-EVIDENCE-v1",
    "evidence_id": "ev_01HM5N6PSAMPLE",
    "canonical_sha256": "deadbeef" * 8,
    "signed_at": "2026-05-27T18:00:00Z",
}
EVIDENCE_BYTES = json.dumps(EVIDENCE_DATA, separators=(",", ":"),
                            ensure_ascii=False).encode("utf-8")
add_raw_blob(
    "02-engine-wire-evidence-seif",
    EVIDENCE_BYTES,
    scope=SCOPE_RAW_BLOB_ENGINE,
    comment=(
        "Engine wire SEIF-EVIDENCE-v1 stored at a .seif path. Per "
        "object_model.py:_JSON_SEIF_PROTOCOLS, this is hashed as a RAW blob "
        "(sha256 of file bytes) — NOT as SCOPE_V3 — because it is engine-"
        "produced JSON, not a dev-tool envelope. Go must branch on the "
        "leading `{` + protocol-id check, not the `.seif` extension alone."
    ),
)

# 3. Dict JSON — typical session-record shape (SCOPE_V2)
add_v2_json(
    "03-json-dict-session-record",
    data={
        "protocol": "SEIF-SESSION-v1",
        "session_number": 293,
        "started_at": "2026-05-27T16:05:40Z",
        "writer": {
            "model": "claude",
            "role": "writer",
            "fs_access": True,
        },
        "type": "SINGLE_POLE",
    },
    comment=(
        "Typical .seif/sessions/session-N.json shape. Exercises SCOPE_V2 with "
        "a nested dict + bool + integer + ISO timestamp string. Sort-keys "
        "guarantees deterministic ordering regardless of source author."
    ),
)

# 4. Raw .md (memo body)
MD_BYTES = (
    "# DESIGN-MEMO Fixture\n\n"
    "This memo body is hashed as a RAW blob (sha256 of file bytes). "
    "No canonicalization applies — every byte counts, including the "
    "trailing newline.\n"
).encode("utf-8")
add_raw_blob(
    "04-raw-md-memo",
    MD_BYTES,
    comment=(
        "Plain Markdown memo. Per object_model.py:_object_hash, everything "
        "that is not an envelope, dict JSON, or known engine wire JSON falls "
        "through to sha256(raw bytes). Locks the byte-exact contract for the "
        ".md catch-all branch."
    ),
)

# 5. UTF-8 non-ASCII (PT-BR accents) — SCOPE_V2 dict
add_v2_json(
    "05-utf8-ptbr-accents-json",
    data={
        "protocol": "SEIF-MODULE-v1",
        "title": "Política de confidencialidade — ratificação 2026",
        "body": "Cláusula órfã: garantia de não-repúdio durante migração.",
        "author": "André",
    },
    comment=(
        "PT-BR with é/ã/ó/í/ç/non-ASCII em-dash. The Python ref emits "
        "ensure_ascii=False which yields raw UTF-8 — Go must do the same "
        "(NOT \\uXXXX-escape). This fixture catches the most common "
        "first-port escape-mode bug."
    ),
)

# 6. UTF-8 non-ASCII — SCOPE_V3 envelope
add_v3_envelope(
    "06-utf8-ptbr-accents-envelope",
    fm={
        "protocol": "SEIF-MODULE-v1",
        "classification": "INTERNAL",
        "instruction": "Módulo de teste com caracteres não-ASCII",
    },
    body={
        "summary": "Ratificação da política de descarte de dados pessoais.",
        "author": "André Cunha Antero de Carvalho",
        "notes": ["não-repúdio", "ciclo encerrado", "ação efetuada"],
    },
    comment=(
        "SCOPE_V3 with non-ASCII in BOTH the YAML frontmatter (instruction) "
        "and the JSON body. YAML emitter must NOT escape these; JSON body "
        "must serialize with ensure_ascii=False. Locks frontmatter-string + "
        "body-string UTF-8 handling in one fixture."
    ),
)

# 7. Deeply nested dict (3+ levels) — SCOPE_V2
add_v2_json(
    "07-deeply-nested-json",
    data={
        "protocol": "SEIF-MAPPER-v1",
        "graph": {
            "nodes": {
                "memo-49": {
                    "edges": {
                        "constrained_by": ["INV-THIN-CLIENT"],
                        "depends_on": ["memo-22", "memo-26"],
                        "metadata": {
                            "as_of": "2026-05-27",
                            "ratified": True,
                            "scores": [0.9, 0.95, 1.0],
                        },
                    },
                },
            },
        },
    },
    comment=(
        "4-level nested dict with a mix of strings, bool, floats, and a list "
        "of floats including an integer-valued 1.0. sort_keys must apply "
        "RECURSIVELY at every depth, and number canonicalization must "
        "PRESERVE the integer-valued-float form (Python emits '1.0', not '1'). "
        "Go's bare json.Unmarshal collapses 1.0 → float64 → '1' on remarshal; "
        "the dispatch MUST use json.Decoder.UseNumber to round-trip."
    ),
)

# 8. Empty containers — SCOPE_V2
add_v2_json(
    "08-empty-containers-json",
    data={
        "protocol": "SEIF-CYCLE-v1",
        "observations": [],
        "amendments": [],
        "metadata": {},
        "title": "",
    },
    comment=(
        "Empty list/dict/string values. Locks the convention that "
        "json.dumps emits [], {}, and \"\" verbatim (no omission). Go's "
        "json.Marshal handles these identically — fixture is the canary."
    ),
)

# 10. SCOPE_V3 envelope with HTML-special chars in BODY string values — catches
#     a Go json.Marshal HTML-escape leak (`<`/`>`/`&` → `<`/`>`/`&`)
#     that diverged 327 of 768 envelopes on the umbrella in Wave 11 Phase B.
add_v3_envelope(
    "10-envelope-html-chars-in-body-strings",
    fm={
        "protocol": "SEIF-CYCLE-v1",
        "classification": "INTERNAL",
        "instruction": "Cycle with HTML chars in body — html-escape canary",
    },
    body={
        "decision": "If any sub-deliverable extends >1-3w, force re-scope (not bundling).",
        "rationale": "<= 200 LoC headroom required",
        "tags": ["html<safe>", "x&y", "<a>+<b>"],
    },
    comment=(
        "Body string values + list values containing literal `<`, `>`, `&`. "
        "Python json.dumps(ensure_ascii=False) emits them VERBATIM. Go's "
        "default json.Marshal HTML-escapes them to `\\u003c` / `\\u003e` / "
        "`\\u0026` — a divergence that surfaced on 327 of 768 umbrella "
        "envelopes (Wave 11 Phase B smoke). The fix is `enc.SetEscapeHTML(false)`."
    ),
)

# 11. SCOPE_V3 envelope with HTML-special chars in OBJECT KEYS — caught the
#     SAME html-escape bug but on the sort-keys re-emit path (writeSortedJSON
#     used json.Marshal(k) which also escapes).
add_v3_envelope(
    "11-envelope-html-chars-in-keys",
    fm={
        "protocol": "SEIF-COHERENCE-GRAPH-v1",
        "classification": "INTERNAL",
        "instruction": "Coherence graph with HTML chars in keys",
    },
    body={
        "host_registry": {
            "<leaf_id>": {"type": "project"},
            "<umbrella_id>": {"type": "federation"},
            "tagged&signed": True,
        },
    },
    comment=(
        "Inner object keys containing `<` and `>`. Caught by writeSortedJSON's "
        "json.Marshal(k) escape leak at envelope.go:350 — 2 of 768 umbrella "
        "envelopes had keys like `<leaf_id>` in nested host-registry maps."
    ),
)

# 12. SCOPE_V3 envelope with integer-valued FLOATS in body — catches the
#     bare-json.Unmarshal collapse `1.0` → float64 → `1`, the same class of bug
#     fixture 07 exercises for SCOPE_V2 but for the envelope-body path through
#     ParseEnvelope. Wave 11 Phase B caught this on the canonical `frequency_hz:
#     432.0` field used in several cycle envelopes.
add_v3_envelope(
    "12-envelope-integer-valued-floats-in-body",
    fm={
        "protocol": "SEIF-CYCLE-v1",
        "classification": "INTERNAL",
        "instruction": "Cycle with integer-valued floats in body — float round-trip canary",
    },
    body={
        "frequency_hz": 432.0,
        "ratio": 1.0,
        "scores": [0.9, 0.95, 1.0],
        "depth": 3,  # mix: pure int alongside integer-valued floats
    },
    comment=(
        "Body fields with float values whose mathematical value equals an "
        "integer (`432.0`, `1.0`). Python's json.dumps preserves the `.0`. "
        "Go's bare json.Unmarshal collapses them to float64 then re-marshals "
        "as `432`, diverging the canonical bytes. The fix is ParseEnvelope "
        "decoding the body via json.Decoder.UseNumber so json.Number preserves "
        "the wire shape."
    ),
)

# 13. SCOPE_V3 envelope with INLINE JSON value in the frontmatter — caught the
#     bug where Python parses `classification: {"foo":1}` as a dict (and emits
#     verbatim with dict insertion order + spaces) while Go parsed it as a raw
#     string then re-emitted with JSON quoting + escaping. Fix: protocol pkg
#     captures inline-JSON frontmatter values as inlineJSON raw bytes so the
#     emit round-trip is byte-equal.
add_v3_envelope(
    "13-envelope-inline-json-in-frontmatter",
    fm={
        # NOTE: this is a SEIF-CYCLE-AUDIT-v1 style cycle audit that piggybacks
        # the `classification` frontmatter slot for structured payload (real
        # umbrella pattern, see c39-p4-drainer-audit-findings-SEALED.seif).
        "protocol": "SEIF-CYCLE-AUDIT-v1",
        "module_id": "fixture-inline-json-frontmatter",
        "classification": {
            "pid_lifecycle_FINE": ["site-a.py:256", "site-b.py:430"],
            "lock_files_FINE": ["site-c.py:399"],
            "ttl_expiry_ACCEPTABLE": [
                {"site": "site-d.py:360", "verdict": "ACCEPTABLE"},
            ],
        },
        "instruction": "Audit finding with structured classification payload",
    },
    body={
        "summary": "P4 drainer audit findings — structured classification frontmatter.",
    },
    comment=(
        "Frontmatter value `classification` is an inline JSON object on the "
        "source line. Python parses it as a dict via _parse_inline_json_value "
        "then emits via json.dumps(val, ensure_ascii=False) — dict-insertion-"
        "order + `, ` / `: ` separators. Go must capture the raw source bytes "
        "(inlineJSON type) and emit them verbatim, otherwise the SCOPE_V3 "
        "canonical bytes diverge: 2 of 768 umbrella envelopes carried this "
        "pattern (s39 + c70 cycle-audit records)."
    ),
)

# 9. SCOPE_V2 with VOLATILE keys present — proves they get stripped
add_v2_json(
    "09-json-with-volatile-keys-stripped",
    data={
        "protocol": "SEIF-MODULE-v1",
        "module_id": "mod-001",
        "title": "Module with embedded volatile fields",
        # All three of these must be stripped from the hash input:
        "fingerprint": {
            "algorithm": "sha256",
            "value": "ffffff...",
            "scope": "v2",
        },
        "integrity_hash": "shouldbeignored",
        "signature": {
            "algorithm": "Ed25519",
            "public_key": "AAAA",
            "signed_hash": "BBBB",
        },
        "payload": {"x": 1, "y": 2},
    },
    comment=(
        "Module with fingerprint+integrity_hash+signature embedded. The Go "
        "port MUST strip all three before hashing (SCOPE_V2 contract). If "
        "the Go side hashes any of these, it'll diverge — this fixture is "
        "the single most important SCOPE_V2 negative-case."
    ),
)

manifest = {
    "protocol_id": PROTOCOL_ID,
    "spec_version": "objectmodel-parity-v1-draft",
    "scope": "fingerprint_byte_equality_python_vs_go",
    "reference_module_python": "seif.core.fingerprint + seif.core.envelope_impl",
    "fingerprint_scopes": {
        SCOPE_SCOPE_V2_JSON: (
            "calculate_fingerprint(data, scope=SCOPE_V2) — strips "
            "{fingerprint, integrity_hash, signature} then json.dumps(sort_keys=True, "
            "separators=(',',':'),  ensure_ascii=False) then sha256-hex."
        ),
        SCOPE_SCOPE_V3_ENVELOPE: (
            "canonical_envelope_bytes(fm, body, for_hash=True) — fm minus "
            "VOLATILE_FRONTMATTER_KEYS via _emit_frontmatter_yaml + '\\n---\\n' + "
            "json.dumps(body minus ROUTING_BODY_KEYS, sort_keys=True, "
            "separators=(',',':'), ensure_ascii=False), then sha256-hex."
        ),
        SCOPE_RAW_BLOB: (
            "sha256(raw_file_bytes) — catch-all for .md / unknown / non-dict JSON."
        ),
        SCOPE_RAW_BLOB_ENGINE: (
            "Same as raw_sha256_blob, but explicitly the engine-wire-JSON-in-.seif "
            "branch (protocol in _JSON_SEIF_PROTOCOLS = {SEIF-EVIDENCE-v1, ...}). "
            "Go must detect this BEFORE attempting SCOPE_V3 parse, otherwise "
            "the bare-`{` will fall through to legacy-JSON rejection."
        ),
    },
    "fixtures": FIXTURES,
}

CORPUS_OUT.parent.mkdir(parents=True, exist_ok=True)
CORPUS_OUT.write_text(
    json.dumps(manifest, indent=2, ensure_ascii=False) + "\n",
    encoding="utf-8",
)
print(f"wrote {CORPUS_OUT} ({len(FIXTURES)} fixtures)")
for fx in FIXTURES:
    print(f"  {fx['name']:<42} {fx['fingerprint_scope']:<28} {fx['expected_sha256'][:16]}...")
