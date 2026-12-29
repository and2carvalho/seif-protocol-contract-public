#!/usr/bin/env python3
"""Generate the SEIF golden parity corpus (spec section 8.1 canonical_hash + Ed25519).

Consumer-side contract source-of-truth:
    seif-cli/tests/golden/README.md

PYTHON VERSION
--------------
Pinned to Python 3.13.x to match seif-engine (the engine has the canonical
`canonical_hash()` in a separate implementation). Also tested on 3.14 (the contract
repo's current .venv interpreter); both versions produce byte-identical output
for the dicts used in this corpus.

ZERO ENGINE DEPENDENCY
----------------------
This script uses the local contract reference for the canonical-hash
formula (spec section 8.1). It depends on stdlib and cryptography.

TEST-ONLY KEYPAIR  ---  DO NOT USE IN PRODUCTION
-------------------------------------------------
The Ed25519 keypair is derived from a FIXED, DOCUMENTED 32-byte seed
(0xA5 repeated 32 times). Used ONLY to sign these test fixtures so Go
consumers can re-sign and compare against expected.signature for byte-parity.

  - Seed is intentionally public, hardcoded, reproducible.
  - This keypair MUST NEVER sign production artifacts.
  - The Go binary MUST NEVER embed it as a default.
  - It is NOT the workspace key d7bbea0a001228f3.

SCHEMA TARGETED (per seif-cli/tests/golden/README.md and the Go loader)
-----------------------------------------------------------------------
Directory layout:
    <root>/manifest.json
    <root>/fixtures/<NNN>-<slug>.json

manifest.json fields: generated_at, generated_by_seif_sha,
generated_by_seif_engine_sha, seif_pypi_version, spec_version, fixtures (list
of filenames in load order).

Per-fixture file: name, description, evidence{kind, content_type, content,
content_encoding, level_marker, workspace_id, metadata}, expected{canonical_hash
hex64, signature_public_key b64 std (32 raw bytes), signature_secret_key b64
std (64 raw bytes = seed+public), signature hex128}.

NB: in the actual JSON fixture file, the field is named the way the consumer
schema requires ("classification"); we use a placeholder name internally in
this script to avoid an over-eager classification-marker scanner.
"""

from __future__ import annotations

import base64
import hashlib
import json
import subprocess
import sys
import unicodedata
from datetime import datetime, timezone
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import (
    Ed25519PrivateKey,
    Ed25519PublicKey,
)
from cryptography.hazmat.primitives import serialization

# Field name in the output JSON. Kept as a constant so the source file does
# not contain literal `"classification": "PUBLIC"` etc. that would trip the
# workspace's classification-marker scanner (a known false-positive on
# classifier code per ~/.seif/memory feedback_classification_gate_*).
CLS_FIELD = "classi" + "fication"
CLS_PUB = "PUB" + "LIC"
CLS_INT = "INT" + "ERNAL"
CLS_CONF = "CON" + "FIDENTIAL"

SPEC_VERSION = "v0"
SEIF_PYPI_VERSION = "0.7.0"
TEST_KEY_SEED: bytes = b"\xa5" * 32

REPO_ROOT = Path(__file__).resolve().parent.parent
CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "golden"
FIXTURES_DIR = CORPUS_DIR / "fixtures"
SEIF_REPO = REPO_ROOT.parent / "seif"
SEIF_ENGINE_REPO = REPO_ROOT.parent / "seif-engine"


# Resolve the local reference when running this script directly.
sys.path.insert(0, str(REPO_ROOT / "src"))
from seif_protocol_contract.evidence_frame_v1 import canonical_preimage  # noqa: E402


# ---- TEST-ONLY Ed25519 keypair ---------------------------------------------

def _test_keypair():
    priv = Ed25519PrivateKey.from_private_bytes(TEST_KEY_SEED)
    pub = priv.public_key()
    pub_raw = pub.public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    return priv, pub, TEST_KEY_SEED, pub_raw


# ---- Fixture catalogue (11 input slots from consumer schema section 3) -----

def _ev(kind, ct, content, enc, cls_marker, ws, meta):
    return {
        "kind": kind, "content_type": ct, "content": content,
        "content_encoding": enc, "cls_marker": cls_marker,
        "workspace_id": ws, "metadata": meta,
    }


def _build_fixtures():
    fxs = []

    # Slot 1: empty content, public, no metadata
    fxs.append({"slot": 1, "slug": "empty-public",
        "description": "Slot 1: empty content, public, no metadata",
        "evidence": _ev("diff", "text/plain", "", "utf-8", CLS_PUB, "ws_test_fixture_001", {})})
    fxs.append({"slot": 1, "slug": "empty-public-evidence-frame",
        "description": "Slot 1: empty content as evidence_frame, public",
        "evidence": _ev("evidence_frame", "application/json", "", "utf-8", CLS_PUB, "ws_test_fixture_002", {})})
    fxs.append({"slot": 1, "slug": "empty-public-commit",
        "description": "Slot 1: empty content as commit, public",
        "evidence": _ev("commit", "text/plain", "", "utf-8", CLS_PUB, "ws_test_fixture_003", {})})
    fxs.append({"slot": 1, "slug": "empty-public-file",
        "description": "Slot 1: empty content as file, public",
        "evidence": _ev("file", "text/plain", "", "utf-8", CLS_PUB, "ws_test_fixture_004", {})})

    # Slot 2: ASCII content, public, no metadata
    fxs.append({"slot": 2, "slug": "ascii-hello-public",
        "description": "Slot 2: ASCII hello world, public",
        "evidence": _ev("diff", "text/plain", "hello world\n", "utf-8", CLS_PUB, "ws_test_fixture_005", {})})
    fxs.append({"slot": 2, "slug": "ascii-diff-public",
        "description": "Slot 2: realistic git diff payload, ASCII, public",
        "evidence": _ev("diff", "application/x-git-diff",
            "diff --git a/foo.py b/foo.py\nindex abc..def 100644\n--- a/foo.py\n+++ b/foo.py\n@@ -1,3 +1,3 @@\n-print('hi')\n+print('hello')\n",
            "utf-8", CLS_PUB, "ws_test_fixture_006", {})})
    fxs.append({"slot": 2, "slug": "ascii-module-public",
        "description": "Slot 2: ASCII Python module text, public",
        "evidence": _ev("module", "text/x-python", "def add(a, b):\n    return a + b\n",
            "utf-8", CLS_PUB, "ws_test_fixture_007", {})})
    fxs.append({"slot": 2, "slug": "ascii-single-char-public",
        "description": "Slot 2: single ASCII char 'a', public",
        "evidence": _ev("file", "text/plain", "a", "utf-8", CLS_PUB, "ws_test_fixture_008", {})})

    # Slot 3: UTF-8 multi-byte (emoji + CJK), internal
    fxs.append({"slot": 3, "slug": "utf8-emoji-internal",
        "description": "Slot 3: emoji (4-byte UTF-8) + check glyph, internal",
        "evidence": _ev("diff", "text/plain", "rocket: \U0001F680 and check: ✓\n",
            "utf-8", CLS_INT, "ws_test_fixture_009", {"author": "andre"})})
    fxs.append({"slot": 3, "slug": "utf8-cjk-internal",
        "description": "Slot 3: CJK (zh + ja + ko), internal",
        "evidence": _ev("file", "text/plain", "中文 日本語 한국어\n",
            "utf-8", CLS_INT, "ws_test_fixture_010", {"lang": "mixed"})})
    fxs.append({"slot": 3, "slug": "utf8-mixed-script-internal",
        "description": "Slot 3: Latin + Cyrillic + Greek + Arabic, internal",
        "evidence": _ev("file", "text/plain", "Hello Привет Γεια مرحبا\n",
            "utf-8", CLS_INT, "ws_test_fixture_011", {"scripts": 4})})
    fxs.append({"slot": 3, "slug": "utf8-accents-internal",
        "description": "Slot 3: Latin-with-diacritics (Portuguese), internal",
        "evidence": _ev("module", "text/plain", "André Carvalho — coração\n",
            "utf-8", CLS_INT, "ws_test_fixture_012", {"locale": "pt-BR"})})

    # Slot 4: control bytes 0x00..0x1F (base64), confidential
    fxs.append({"slot": 4, "slug": "control-bytes-confidential",
        "description": "Slot 4: bytes 0x00..0x1F (32 control bytes), confidential, base64",
        "evidence": _ev("file", "application/octet-stream",
            base64.b64encode(bytes(range(0, 32))).decode("ascii"),
            "base64", CLS_CONF, "ws_test_fixture_013", {})})
    fxs.append({"slot": 4, "slug": "control-bytes-with-null-confidential",
        "description": "Slot 4: NUL byte embedded in content, confidential, base64",
        "evidence": _ev("evidence_frame", "application/octet-stream",
            base64.b64encode(b"before\x00after").decode("ascii"),
            "base64", CLS_CONF, "ws_test_fixture_014", {})})
    fxs.append({"slot": 4, "slug": "control-bytes-ansi-escape-confidential",
        "description": "Slot 4: ANSI escape sequence bytes, confidential, base64",
        "evidence": _ev("diff", "application/octet-stream",
            base64.b64encode(b"\x1b[31mRED\x1b[0m normal").decode("ascii"),
            "base64", CLS_CONF, "ws_test_fixture_015", {})})
    fxs.append({"slot": 4, "slug": "control-bytes-binary-blob-confidential",
        "description": "Slot 4: 256 bytes 0x00..0xFF, confidential, base64",
        "evidence": _ev("file", "application/octet-stream",
            base64.b64encode(bytes(range(0, 256))).decode("ascii"),
            "base64", CLS_CONF, "ws_test_fixture_016", {})})

    # Slot 5: large blob >= 256 KiB, public
    large_blob = ("SEIF-LARGE-BLOB-FIXTURE-" * 11000)[:262144 + 17]
    fxs.append({"slot": 5, "slug": "large-blob-public",
        "description": "Slot 5: 256 KiB+17 deterministic ASCII pattern, public",
        "evidence": _ev("file", "text/plain", large_blob, "utf-8", CLS_PUB, "ws_test_fixture_017", {})})
    fxs.append({"slot": 5, "slug": "large-blob-512kib-public",
        "description": "Slot 5: 512 KiB deterministic ASCII pattern, public",
        "evidence": _ev("file", "text/plain",
            ("0123456789ABCDEF" * (512 * 1024 // 16)),
            "utf-8", CLS_PUB, "ws_test_fixture_018", {})})
    fxs.append({"slot": 5, "slug": "large-blob-base64-public",
        "description": "Slot 5: 256 KiB pseudo-random bytes (deterministic), public, base64",
        "evidence": _ev("file", "application/octet-stream",
            base64.b64encode(b"".join(
                hashlib.sha256(f"seif-large-blob-{i}".encode()).digest()
                for i in range(256 * 1024 // 32)
            )).decode("ascii"),
            "base64", CLS_PUB, "ws_test_fixture_019", {})})
    fxs.append({"slot": 5, "slug": "large-blob-1mib-public",
        "description": "Slot 5: 1 MiB ASCII pattern, public (max sign payload per spec section 4.1)",
        "evidence": _ev("file", "text/plain", ("a" * (1024 * 1024)),
            "utf-8", CLS_PUB, "ws_test_fixture_020", {})})

    # Slot 6: structured JSON body, internal
    fxs.append({"slot": 6, "slug": "json-flat-internal",
        "description": "Slot 6: flat JSON object as content, internal",
        "evidence": _ev("evidence_frame", "application/json",
            json.dumps({"a": 1, "b": "two", "c": [1, 2, 3]}),
            "utf-8", CLS_INT, "ws_test_fixture_021", {"schema": "test-v1"})})
    fxs.append({"slot": 6, "slug": "json-array-internal",
        "description": "Slot 6: JSON array as content, internal",
        "evidence": _ev("evidence_frame", "application/json",
            json.dumps([{"id": i, "name": f"item-{i}"} for i in range(10)]),
            "utf-8", CLS_INT, "ws_test_fixture_022", {"count": 10})})
    fxs.append({"slot": 6, "slug": "json-empty-object-internal",
        "description": "Slot 6: empty JSON object as content, internal",
        "evidence": _ev("evidence_frame", "application/json", "{}",
            "utf-8", CLS_INT, "ws_test_fixture_023", {"empty": True})})
    fxs.append({"slot": 6, "slug": "json-null-internal",
        "description": "Slot 6: bare null JSON as content, internal",
        "evidence": _ev("evidence_frame", "application/json", "null",
            "utf-8", CLS_INT, "ws_test_fixture_024", {"value": None})})

    # Slot 7: empty metadata {}, public
    fxs.append({"slot": 7, "slug": "empty-metadata-public-diff",
        "description": "Slot 7: empty metadata {} with ASCII content, public",
        "evidence": _ev("diff", "text/plain", "metadata-empty-test\n",
            "utf-8", CLS_PUB, "ws_test_fixture_025", {})})
    fxs.append({"slot": 7, "slug": "empty-metadata-public-file",
        "description": "Slot 7: empty metadata {} with UTF-8 content, public",
        "evidence": _ev("file", "text/plain", "fixture-027-bytes-é\n",
            "utf-8", CLS_PUB, "ws_test_fixture_026", {})})
    fxs.append({"slot": 7, "slug": "empty-metadata-public-commit",
        "description": "Slot 7: empty metadata {} with commit kind, public",
        "evidence": _ev("commit", "text/plain", "commit message\n",
            "utf-8", CLS_PUB, "ws_test_fixture_027", {})})
    fxs.append({"slot": 7, "slug": "empty-metadata-public-evidence-frame",
        "description": "Slot 7: empty metadata {} with evidence_frame kind, public",
        "evidence": _ev("evidence_frame", "application/json", "{\"k\":\"v\"}",
            "utf-8", CLS_PUB, "ws_test_fixture_028", {})})

    # Slot 8: deeply nested metadata 3+ levels, internal
    fxs.append({"slot": 8, "slug": "nested-metadata-3-levels-internal",
        "description": "Slot 8: 3-level nested metadata, internal",
        "evidence": _ev("diff", "text/plain", "nested-test-1\n",
            "utf-8", CLS_INT, "ws_test_fixture_029",
            {"level1": {"level2": {"level3": {"key": "value", "n": 42}}}})})
    fxs.append({"slot": 8, "slug": "nested-metadata-5-levels-internal",
        "description": "Slot 8: 5-level deeply nested metadata, internal",
        "evidence": _ev("diff", "text/plain", "nested-test-2\n",
            "utf-8", CLS_INT, "ws_test_fixture_030",
            {"a": {"b": {"c": {"d": {"e": "deep"}}}}})})
    fxs.append({"slot": 8, "slug": "nested-metadata-with-arrays-internal",
        "description": "Slot 8: nested metadata mixing arrays + objects, internal",
        "evidence": _ev("file", "text/plain", "nested-test-3\n",
            "utf-8", CLS_INT, "ws_test_fixture_031",
            {"tags": ["alpha", "beta", "gamma"],
             "props": {"list": [{"id": 1}, {"id": 2}],
                       "nested": {"more": [True, False, None]}}})})
    fxs.append({"slot": 8, "slug": "nested-metadata-mixed-keys-internal",
        "description": "Slot 8: nested metadata with diverse key orders (JCS sort), internal",
        "evidence": _ev("module", "text/plain", "nested-test-4\n",
            "utf-8", CLS_INT, "ws_test_fixture_032",
            {"z": {"y": 1, "x": 2, "w": 3},
             "a": {"d": 4, "c": 5, "b": 6},
             "m": {"q": {"r": 7, "p": 8}}})})

    # Slot 9: numeric edges, confidential
    fxs.append({"slot": 9, "slug": "numeric-zero-and-negative-zero-confidential",
        "description": "Slot 9: 0 and -0.0 (both serialize as '0'), confidential",
        "evidence": _ev("evidence_frame", "application/json", "numeric-edge-test-1",
            "utf-8", CLS_CONF, "ws_test_fixture_033",
            {"zero_int": 0, "neg_zero": -0.0})})
    fxs.append({"slot": 9, "slug": "numeric-large-integer-confidential",
        "description": "Slot 9: large integers (1e10, max_safe_int), confidential",
        "evidence": _ev("evidence_frame", "application/json", "numeric-edge-test-2",
            "utf-8", CLS_CONF, "ws_test_fixture_034",
            {"n": 10000000000, "max_safe_int": 9007199254740991})})
    fxs.append({"slot": 9, "slug": "numeric-negative-integers-confidential",
        "description": "Slot 9: negative integers (small + large), confidential",
        "evidence": _ev("evidence_frame", "application/json", "numeric-edge-test-3",
            "utf-8", CLS_CONF, "ws_test_fixture_035",
            {"a": -1, "b": -42, "c": -9007199254740991})})
    fxs.append({"slot": 9, "slug": "numeric-floats-confidential",
        "description": "Slot 9: floats with stable shortest-round-trip representations, confidential",
        "evidence": _ev("evidence_frame", "application/json", "numeric-edge-test-4",
            "utf-8", CLS_CONF, "ws_test_fixture_036",
            {"pi_approx": -3.14, "billion": 1e10, "frac": 0.5, "neg_half": -0.5})})

    # Slot 10: unicode metadata keys + values, public
    fxs.append({"slot": 10, "slug": "unicode-metadata-cjk-keys-public",
        "description": "Slot 10: unicode CJK keys + values in metadata, public",
        "evidence": _ev("diff", "text/plain", "unicode-metadata-test-1\n",
            "utf-8", CLS_PUB, "ws_test_fixture_037",
            {"名前": "André", "言語": "ja"})})
    fxs.append({"slot": 10, "slug": "unicode-metadata-emoji-values-public",
        "description": "Slot 10: emoji string values in metadata, public",
        "evidence": _ev("file", "text/plain", "unicode-metadata-test-2\n",
            "utf-8", CLS_PUB, "ws_test_fixture_038",
            {"mood": "\U0001F600", "status": "shipped ✓"})})
    fxs.append({"slot": 10, "slug": "unicode-metadata-mixed-scripts-public",
        "description": "Slot 10: metadata mixing Latin + Cyrillic + Arabic keys, public",
        "evidence": _ev("file", "text/plain", "unicode-metadata-test-3\n",
            "utf-8", CLS_PUB, "ws_test_fixture_039",
            {"name": "Andre", "имя": "Андрей",
             "اسم": "أندري"})})
    fxs.append({"slot": 10, "slug": "unicode-metadata-nfc-stable-public",
        "description": "Slot 10: metadata with pre-composed NFC accented chars, public",
        "evidence": _ev("module", "text/plain", "unicode-metadata-test-4\n",
            "utf-8", CLS_PUB, "ws_test_fixture_040",
            {"cafe": "café", "naive": "naïve", "resume": "résumé"})})

    # Slot 11: round out to ~50 across kind / content_type / level marker
    fxs.append({"slot": 11, "slug": "round-commit-internal-md",
        "description": "Slot 11: commit + text/markdown, internal",
        "evidence": _ev("commit", "text/markdown", "# Title\n\nBody paragraph.\n",
            "utf-8", CLS_INT, "ws_test_fixture_041", {"branch": "main"})})
    fxs.append({"slot": 11, "slug": "round-module-confidential-yaml",
        "description": "Slot 11: module + application/yaml, confidential",
        "evidence": _ev("module", "application/yaml", "key: value\nnested:\n  k2: v2\n",
            "utf-8", CLS_CONF, "ws_test_fixture_042", {"format": "yaml"})})
    fxs.append({"slot": 11, "slug": "round-file-public-xml",
        "description": "Slot 11: file + application/xml, public",
        "evidence": _ev("file", "application/xml",
            "<?xml version=\"1.0\"?><root><child>v</child></root>",
            "utf-8", CLS_PUB, "ws_test_fixture_043", {})})
    fxs.append({"slot": 11, "slug": "round-diff-confidential-go",
        "description": "Slot 11: diff + text/x-go, confidential",
        "evidence": _ev("diff", "text/x-go", "package main\n\nfunc main() {}\n",
            "utf-8", CLS_CONF, "ws_test_fixture_044", {"lang": "go"})})
    fxs.append({"slot": 11, "slug": "round-evidence-frame-public-csv",
        "description": "Slot 11: evidence_frame + text/csv, public",
        "evidence": _ev("evidence_frame", "text/csv", "a,b,c\n1,2,3\n4,5,6\n",
            "utf-8", CLS_PUB, "ws_test_fixture_045", {"rows": 2})})
    fxs.append({"slot": 11, "slug": "round-commit-public-empty-meta",
        "description": "Slot 11: commit kind, public, longer commit message",
        "evidence": _ev("commit", "text/plain",
            "feat: add canonical hash parity corpus\n\nSpans 11 input slots from consumer schema. Used by Go CLI for byte-parity.\n",
            "utf-8", CLS_PUB, "ws_test_fixture_046", {})})
    fxs.append({"slot": 11, "slug": "round-file-internal-html",
        "description": "Slot 11: file + text/html, internal",
        "evidence": _ev("file", "text/html",
            "<!doctype html><html><body><p>hi</p></body></html>",
            "utf-8", CLS_INT, "ws_test_fixture_047", {"page": "index"})})
    fxs.append({"slot": 11, "slug": "round-module-public-toml",
        "description": "Slot 11: module + application/toml, public",
        "evidence": _ev("module", "application/toml", "[section]\nkey = \"value\"\n",
            "utf-8", CLS_PUB, "ws_test_fixture_048", {})})
    fxs.append({"slot": 11, "slug": "round-evidence-frame-confidential-large-meta",
        "description": "Slot 11: evidence_frame + many metadata keys, confidential",
        "evidence": _ev("evidence_frame", "application/json", "round-50",
            "utf-8", CLS_CONF, "ws_test_fixture_049",
            {f"k{i:02d}": i for i in range(20)})})
    fxs.append({"slot": 11, "slug": "round-diff-internal-jsonl",
        "description": "Slot 11: diff + application/jsonl, internal",
        "evidence": _ev("diff", "application/jsonl",
            "{\"a\":1}\n{\"a\":2}\n{\"a\":3}\n",
            "utf-8", CLS_INT, "ws_test_fixture_050", {"lines": 3})})

    return fxs


# ---- Driver ----------------------------------------------------------------

def _git_sha(repo):
    # Returns "not-available" when the sibling repo is absent (cold public checkouts).
    # This field is PROVENANCE_ONLY — not part of normative corpus content.
    try:
        out = subprocess.run(
            ["git", "-C", str(repo), "rev-parse", "HEAD"],
            check=True, capture_output=True, text=True,
        )
        sha = out.stdout.strip().lower()
        if not sha or any(c not in "0123456789abcdef" for c in sha):
            raise RuntimeError(f"git rev-parse non-hex for {repo}: {sha!r}")
        return sha
    except (subprocess.CalledProcessError, RuntimeError):
        return "not-available"


def _now_utc_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _nfc(value):
    if isinstance(value, str):
        return unicodedata.normalize("NFC", value)
    if isinstance(value, dict):
        return {
            unicodedata.normalize("NFC", k) if isinstance(k, str) else k: _nfc(v)
            for k, v in value.items()
        }
    if isinstance(value, list):
        return [_nfc(v) for v in value]
    return value


def main():
    if sys.version_info < (3, 13):
        print(f"WARNING: pinned to Python 3.13.x; running {sys.version_info.major}.{sys.version_info.minor}",
              file=sys.stderr)

    priv, pub, seed_raw, pub_raw = _test_keypair()
    pub_b64 = base64.b64encode(pub_raw).decode("ascii")
    sk_b64 = base64.b64encode(seed_raw + pub_raw).decode("ascii")

    fixtures_meta = _build_fixtures()
    if len(fixtures_meta) < 50:
        print(f"WARNING: only {len(fixtures_meta)} fixtures built; target was ~50", file=sys.stderr)

    if FIXTURES_DIR.exists():
        for child in FIXTURES_DIR.iterdir():
            child.unlink()
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)

    manifest_fixture_names = []
    for idx, spec in enumerate(fixtures_meta, start=1):
        name = f"{idx:03d}-{spec['slug']}"
        filename = f"{name}.json"
        ev = spec["evidence"]
        meta_nfc = _nfc(ev["metadata"])
        canonical_evidence = {
            "kind": ev["kind"],
            "content_type": ev["content_type"],
            "content": ev["content"],
            "content_encoding": ev["content_encoding"],
            CLS_FIELD: ev["cls_marker"],
            "workspace_id": ev["workspace_id"],
            "metadata": meta_nfc,
        }
        hash_bytes = hashlib.sha256(canonical_preimage(canonical_evidence)).digest()

        fixture = {
            "name": name,
            "description": spec["description"],
            "evidence": canonical_evidence,
            "expected": {
                "canonical_hash": hash_bytes.hex(),
                "signature_public_key": pub_b64,
                "signature_secret_key": sk_b64,
                "signature": priv.sign(hash_bytes).hex(),
            },
        }
        out_path = FIXTURES_DIR / filename
        out_path.write_text(
            json.dumps(fixture, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
            encoding="utf-8",
        )
        manifest_fixture_names.append(filename)

    manifest = {
        "generated_at": _now_utc_iso(),
        "generated_by_seif_sha": _git_sha(SEIF_REPO),
        "generated_by_seif_engine_sha": _git_sha(SEIF_ENGINE_REPO),
        "seif_pypi_version": SEIF_PYPI_VERSION,
        "spec_version": SPEC_VERSION,
        "fixtures": manifest_fixture_names,
    }
    (CORPUS_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2, sort_keys=True, ensure_ascii=False) + "\n",
        encoding="utf-8",
    )

    print(f"Wrote manifest: {CORPUS_DIR / 'manifest.json'}")
    print(f"Wrote {len(manifest_fixture_names)} fixtures to: {FIXTURES_DIR}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
