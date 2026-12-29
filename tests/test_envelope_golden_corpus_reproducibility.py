"""SEIF-ENVELOPE-v1 SCOPE_V3 golden corpus immutability + reproducibility test.

Per docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md section 6.3: the envelope corpus
is immutable once landed on main. This test re-runs
`scripts/generate-envelope-golden-corpus.py` and asserts byte-for-byte equality
with committed fixtures (skipping `generated_at` in manifest).

If this test fails, EITHER:
  (a) the generator or envelope_v1.py changed canonical output — bump
      manifest.spec_version and regenerate, OR
  (b) committed fixtures were edited in-place (forbidden — regenerate instead).
"""

from __future__ import annotations

import hashlib
import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

REPO_ROOT = Path(__file__).resolve().parent.parent
GENERATOR = REPO_ROOT / "scripts" / "generate-envelope-golden-corpus.py"
COMMITTED_CORPUS = REPO_ROOT / "tests" / "fixtures" / "envelope"
COMMITTED_MANIFEST = COMMITTED_CORPUS / "manifest.json"
COMMITTED_FIXTURES = COMMITTED_CORPUS / "fixtures"
COMMITTED_INPUTS = COMMITTED_CORPUS / "inputs"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def regenerated_corpus(tmp_path_factory) -> Path:
    if not GENERATOR.exists():
        pytest.skip(f"generator script missing at {GENERATOR}")
    if not COMMITTED_MANIFEST.exists():
        pytest.skip(f"committed corpus missing at {COMMITTED_MANIFEST}")

    tmp = tmp_path_factory.mktemp("regen-envelope")
    work_root = tmp / "work"
    (work_root / "scripts").mkdir(parents=True)
    (work_root / "src" / "seif_protocol_contract").mkdir(parents=True)

    shutil.copy2(GENERATOR, work_root / "scripts" / "generate-envelope-golden-corpus.py")
    shutil.copytree(
        REPO_ROOT / "src" / "seif_protocol_contract",
        work_root / "src" / "seif_protocol_contract",
        dirs_exist_ok=True,
    )

    proc = subprocess.run(
        [sys.executable, str(work_root / "scripts" / "generate-envelope-golden-corpus.py")],
        capture_output=True,
        text=True,
        cwd=str(work_root),
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"generator failed: rc={proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return work_root / "tests" / "fixtures" / "envelope"


def test_regenerated_fixture_set_matches_committed(regenerated_corpus: Path) -> None:
    committed = sorted(p.name for p in COMMITTED_FIXTURES.glob("*.json"))
    regenerated = sorted(p.name for p in (regenerated_corpus / "fixtures").glob("*.json"))
    assert committed == regenerated, (
        f"fixture file set diverged:\n  committed: {committed}\n  regenerated: {regenerated}"
    )


def test_regenerated_input_set_matches_committed(regenerated_corpus: Path) -> None:
    committed = sorted(p.name for p in COMMITTED_INPUTS.glob("*.seif"))
    regenerated = sorted(p.name for p in (regenerated_corpus / "inputs").glob("*.seif"))
    assert committed == regenerated, (
        f"input file set diverged:\n  committed: {committed}\n  regenerated: {regenerated}"
    )


def test_each_fixture_bytes_match(regenerated_corpus: Path) -> None:
    diffs: list[str] = []
    for committed in sorted(COMMITTED_FIXTURES.glob("*.json")):
        regen = regenerated_corpus / "fixtures" / committed.name
        if not regen.exists():
            diffs.append(f"{committed.name}: missing in regenerated set")
            continue
        if _sha256_file(committed) != _sha256_file(regen):
            diffs.append(f"{committed.name}: byte mismatch")
    assert not diffs, (
        "Fixture immutability VIOLATED. Bump manifest.spec_version + regenerate. "
        "Differences:\n  " + "\n  ".join(diffs)
    )


def test_each_input_bytes_match(regenerated_corpus: Path) -> None:
    diffs: list[str] = []
    for committed in sorted(COMMITTED_INPUTS.glob("*.seif")):
        regen = regenerated_corpus / "inputs" / committed.name
        if not regen.exists():
            diffs.append(f"{committed.name}: missing in regenerated set")
            continue
        if _sha256_file(committed) != _sha256_file(regen):
            diffs.append(f"{committed.name}: byte mismatch")
    assert not diffs, (
        "Input .seif immutability VIOLATED. Regenerate corpus. "
        "Differences:\n  " + "\n  ".join(diffs)
    )


def test_manifest_matches_modulo_generated_at(regenerated_corpus: Path) -> None:
    committed = json.loads(COMMITTED_MANIFEST.read_text(encoding="utf-8"))
    regen = json.loads((regenerated_corpus / "manifest.json").read_text(encoding="utf-8"))
    for k in ("generated_at",):
        committed.pop(k, None)
        regen.pop(k, None)
    assert committed == regen, (
        f"manifest diverged (excluding generated_at):\n  committed: {committed}\n  regenerated: {regen}"
    )
