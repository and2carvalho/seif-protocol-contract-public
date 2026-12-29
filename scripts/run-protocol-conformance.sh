#!/usr/bin/env bash
# Protocol Conformance Harness — SEIF Protocol v0.1 first baseline
#
# Deterministic entry point for cross-implementation canonical-hash conformance.
# Exits 0 on full pass; exits non-zero on any failure.
#
# Usage:
#   bash scripts/run-protocol-conformance.sh [--seif-cli PATH] [--corpus-manifest PATH]
#
# Binds:
#   Protocol corpus:   corpus/protocol-conformance-manifest-v0.1.json
#   Python impl:       seif_protocol_contract (this repo, installed via pyproject.toml)
#   Go impl:           seif-cli binary (default: seif-c23-baseline on PATH; override with --seif-cli)
#
# What this harness proves:
#   (A) Python golden corpus reproducibility: regenerated fixtures == committed fixtures (byte-for-byte)
#   (B) Envelope v1.1 golden corpus reproducibility: same
#   (C) Cross-implementation canonical-hash parity: Go CLI and Python engine produce identical
#       canonical_hash for every vector in the cross-impl layer of the corpus manifest
#
# What this harness does NOT test:
#   - Network/HTTP integration (isolate those; they are NOT part of Protocol conformance)
#   - Full engine test suite (1300+ tests; many have environment/socket dependencies)
#   - Legacy Python seif package (excluded from governed client authority)
#
# Environment: Python 3.11+ recommended; will use .venv/ if present, else system python3.
# No network access required.

set -euo pipefail

REPO_ROOT="$(cd "$(dirname "$0")/.." && pwd)"
SEIF_CLI="${SEIF_CLI:-}"
CORPUS_MANIFEST="${REPO_ROOT}/corpus/protocol-conformance-manifest-v0.1.json"
PASS=0
FAIL=0
SKIPPED=0

_pass() { echo "  PASS: $1"; PASS=$((PASS+1)); }
_fail() { echo "  FAIL: $1"; FAIL=$((FAIL+1)); }
_skip() { echo "  SKIP: $1"; SKIPPED=$((SKIPPED+1)); }

while [[ $# -gt 0 ]]; do
  case $1 in
    --seif-cli) SEIF_CLI="$2"; shift 2;;
    --corpus-manifest) CORPUS_MANIFEST="$2"; shift 2;;
    *) echo "unknown arg: $1"; exit 1;;
  esac
done

if [[ "$CORPUS_MANIFEST" != /* ]]; then CORPUS_MANIFEST="${REPO_ROOT}/${CORPUS_MANIFEST}"; fi

echo "=== SEIF Protocol Conformance Harness ==="
echo "  repo:             $REPO_ROOT"
echo "  corpus manifest:  $CORPUS_MANIFEST"
echo "  seif-cli:         ${SEIF_CLI:-<not provided; cross-impl Go tests will be skipped>}"
echo ""

# ── Python environment ──────────────────────────────────────────────────────
echo "── (0) Python environment ──"
python_is_compatible() {
  "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 11) else 1)' >/dev/null 2>&1
}
if [[ -n "${PYTHON_BIN:-}" ]]; then
  PYTHON="$PYTHON_BIN"
  if ! command -v "$PYTHON" >/dev/null 2>&1 || ! python_is_compatible "$PYTHON"; then
    echo "ERROR: PYTHON_BIN must point to Python 3.11 or newer" >&2
    exit 2
  fi
  echo "  using PYTHON_BIN: $PYTHON"
elif [[ -d "${REPO_ROOT}/.venv" ]]; then
  PYTHON="${REPO_ROOT}/.venv/bin/python3"
  if ! python_is_compatible "$PYTHON"; then
    echo "ERROR: ${PYTHON} must be Python 3.11 or newer" >&2
    exit 2
  fi
  echo "  using .venv: $PYTHON"
else
  PYTHON=""
  for candidate in python3.14 python3.13 python3.12 python3.11 python3; do
    if command -v "$candidate" >/dev/null 2>&1 && python_is_compatible "$candidate"; then PYTHON="$candidate"; break; fi
  done
  if [[ -z "$PYTHON" ]]; then echo "ERROR: Python 3.11+ is required" >&2; exit 2; fi
  echo "  using compatible Python: $(command -v "$PYTHON")"
fi

# Run from source without changing the caller's Python environment. The engine
# checkout supplies the independent canonical-hash implementation when present.
export PYTHONPATH="${REPO_ROOT}/src:${REPO_ROOT}/../seif-engine/src${PYTHONPATH:+:${PYTHONPATH}}"
export REPO_ROOT CORPUS_MANIFEST SEIF_CLI
if ! "$PYTHON" -c "import seif_protocol_contract" 2>/dev/null; then
  echo "ERROR: seif_protocol_contract is not importable from ${REPO_ROOT}/src" >&2
  exit 2
fi

PYTHON_VERSION=$("$PYTHON" --version 2>&1)
echo "  $PYTHON_VERSION"
echo ""

# ── (A) Python golden corpus reproducibility ────────────────────────────────
echo "── (A) SEIF-EVIDENCE-v1 golden corpus reproducibility ──"
if "$PYTHON" -m pytest \
    "${REPO_ROOT}/tests/test_golden_corpus_reproducibility.py" \
    -q --tb=short 2>&1 | tail -5; then
  _pass "golden corpus reproducibility"
else
  _fail "golden corpus reproducibility"
fi
echo ""

# ── (B) Envelope v1.1 corpus reproducibility ────────────────────────────────
echo "── (B) SEIF-ENVELOPE-v1.1 golden corpus reproducibility ──"
if "$PYTHON" -m pytest \
    "${REPO_ROOT}/tests/test_envelope_golden_corpus_reproducibility.py" \
    -q --tb=short 2>&1 | tail -5; then
  _pass "envelope v1.1 corpus reproducibility"
else
  _fail "envelope v1.1 corpus reproducibility"
fi
echo ""

# ── (C) Cross-implementation canonical-hash parity ─────────────────────────
echo "── (C) Cross-implementation canonical-hash parity (Go↔Python) ──"

if [[ -z "$SEIF_CLI" ]]; then
  SEIF_CLI_FOUND=$(command -v seif-c23-baseline 2>/dev/null || true)
  if [[ -n "$SEIF_CLI_FOUND" ]]; then
    SEIF_CLI="$SEIF_CLI_FOUND"
    echo "  found seif-c23-baseline on PATH: $SEIF_CLI"
  else
    _skip "seif-cli not found; pass --seif-cli PATH to enable cross-impl tests"
    echo ""
  fi
fi

if [[ -n "$SEIF_CLI" ]]; then
  # For each cross-impl layer entry in corpus manifest, verify Go and Python match
  if "$PYTHON" - <<'PYEOF'
import json, hashlib, os, subprocess, sys
from pathlib import Path

repo = Path(os.environ["REPO_ROOT"])
manifest_path = Path(os.environ["CORPUS_MANIFEST"])
manifest = json.loads(manifest_path.read_text())
cross_impl = [e for e in manifest["entries"] if e["layer"] == "SEIF-EVIDENCE-v1/cross-impl"]

seif_cli = os.environ["SEIF_CLI"]
sys.path.insert(0, str(repo / "src"))
engine_src = repo.parent / "seif-engine" / "src"
if engine_src.is_dir(): sys.path.insert(0, str(engine_src))

try:
    from seif_engine.provenance.evidence_store import canonical_hash as engine_canonical_hash
    has_engine = True
except ImportError:
    has_engine = False

# Standalone JCS+SHA256 implementation for environments without seif_engine
def standalone_canonical_hash(*, kind, content_type, content, content_encoding, classification, workspace_id, metadata):
    import hashlib, json
    try:
        from seif_protocol_contract import jcs as _jcs
        jcs_fn = _jcs.canonicalize
    except ImportError:
        try:
            import jcs as _jcs2; jcs_fn = _jcs2.canonicalize
        except ImportError:
            # fallback: deterministic json.dumps with sort_keys
            def jcs_fn(d): return json.dumps(d, sort_keys=True, separators=(',',':')).encode()
    content_bytes = content.encode('utf-8') if content_encoding == 'utf-8' else __import__('base64').b64decode(content)
    content_sha256 = hashlib.sha256(content_bytes).hexdigest()
    meta_jcs = jcs_fn(metadata).decode('utf-8')
    canonical_str = (
        f"SEIF-EVIDENCE-v1\n"
        f"kind={kind}\n"
        f"content_type={content_type}\n"
        f"content_sha256={content_sha256}\n"
        f"classification={classification}\n"
        f"workspace_id={workspace_id}\n"
        f"metadata={meta_jcs}\n"
    )
    return hashlib.sha256(canonical_str.encode('utf-8')).hexdigest()

all_pass = True
for entry in cross_impl:
    vector_path = repo / entry["path"]
    vector = json.loads(vector_path.read_text())
    ev = vector["evidence"]
    expected_hash = vector["expected"]["canonical_hash"]

    # Python side
    try:
        if has_engine:
            python_hash = engine_canonical_hash(
                kind=ev["kind"], content_type=ev["content_type"],
                content=ev["content"], content_encoding=ev["content_encoding"],
                classification=ev["classification"], workspace_id=ev["workspace_id"],
                metadata=ev.get("metadata", {})
            ).hex()
        else:
            python_hash = standalone_canonical_hash(
                kind=ev["kind"], content_type=ev["content_type"],
                content=ev["content"], content_encoding=ev["content_encoding"],
                classification=ev["classification"], workspace_id=ev["workspace_id"],
                metadata=ev.get("metadata", {})
            )
    except Exception as e:
        print(f"  FAIL [{entry['id']}] Python error: {e}")
        all_pass = False
        continue

    try:
        go = subprocess.run([seif_cli, "canonical-hash", "-"], input=json.dumps(ev),
                            text=True, capture_output=True, check=True)
        go_hash = go.stdout.strip()
    except Exception as e:
        print(f"  FAIL [{entry['id']}] Go CLI error: {e}")
        all_pass = False
        continue
    vector_pass = python_hash == expected_hash == go_hash
    print(f"  {'PASS' if vector_pass else 'FAIL'} [{entry['id']}] Python={python_hash[:16]}... Go={go_hash[:16]}... expected={expected_hash[:16]}...")
    if not vector_pass:
        all_pass = False

sys.exit(0 if all_pass else 1)
PYEOF
  then
    _pass "cross-implementation canonical-hash parity"
  else
    _fail "cross-implementation canonical-hash parity"
  fi
  echo ""
fi

# ── Corpus manifest integrity ───────────────────────────────────────────────
echo "── (D) Corpus manifest integrity ──"
if "$PYTHON" - <<'PYEOF'
import hashlib, json, os, sys
from pathlib import Path

repo = Path(os.environ["REPO_ROOT"])
manifest_path = Path(os.environ["CORPUS_MANIFEST"])
manifest_bytes = manifest_path.read_bytes()
manifest = json.loads(manifest_bytes)

errors = []
for entry in manifest["entries"]:
    f = repo / entry["path"]
    if not f.exists():
        errors.append(f"missing: {entry['path']}")
        continue
    actual = hashlib.sha256(f.read_bytes()).hexdigest()
    if actual != entry["sha256"]:
        errors.append(f"SHA mismatch: {entry['path']} expected={entry['sha256'][:16]}... actual={actual[:16]}...")

if errors:
    for e in errors:
        print(f"  FAIL: {e}")
    sys.exit(1)
else:
    print(f"  all {len(manifest['entries'])} corpus entries verified")
    print(f"  manifest sha256: {hashlib.sha256(manifest_bytes).hexdigest()}")
PYEOF
then
  _pass "corpus manifest integrity"
else
  _fail "corpus manifest integrity"
fi
echo ""

# ── Summary ─────────────────────────────────────────────────────────────────
echo "=== SUMMARY ==="
echo "  PASS:    $PASS"
echo "  FAIL:    $FAIL"
echo "  SKIPPED: $SKIPPED"
echo ""

if [[ $FAIL -gt 0 ]]; then
  echo "PROTOCOL_CONFORMANCE: FAIL"
  exit 1
else
  echo "PROTOCOL_CONFORMANCE: PASS"
  exit 0
fi
