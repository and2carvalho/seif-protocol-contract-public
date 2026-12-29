"""Golden parity corpus immutability + reproducibility test.

Per consumer schema section 6: the corpus is immutable once landed on main.
A corpus that can be edited in-place cannot prove a Go implementation matches
a Python implementation at a specific point in time.

This test re-runs `scripts/generate-golden-corpus.py` against a fresh temp
output dir and asserts byte-for-byte equality with the committed fixtures
(skipping `generated_at` since that is a generation timestamp).

If this test fails, EITHER:
  (a) the generator script was changed in a way that affects fixture bytes
      (legitimate iff `spec_version` is also bumped per consumer schema
      section 6 "When to bump spec_version"), OR
  (b) the committed fixtures were tampered with in-place (which the corpus
      contract forbids — bump spec_version and regenerate instead).

The generator uses the contract reference independently of the engine.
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
GENERATOR = REPO_ROOT / "scripts" / "generate-golden-corpus.py"
COMMITTED_CORPUS = REPO_ROOT / "tests" / "fixtures" / "golden"
COMMITTED_MANIFEST = COMMITTED_CORPUS / "manifest.json"
COMMITTED_FIXTURES = COMMITTED_CORPUS / "fixtures"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


@pytest.fixture(scope="module")
def regenerated_corpus(tmp_path_factory) -> Path:
    """Re-run the generator into a temp area mirroring the repo layout."""
    if not GENERATOR.exists():
        pytest.skip(f"generator script missing at {GENERATOR}")
    if not COMMITTED_MANIFEST.exists():
        pytest.skip(f"committed corpus missing at {COMMITTED_MANIFEST}")

    tmp = tmp_path_factory.mktemp("regen")
    # The generator writes relative to its OWN script path's parent.parent,
    # so we copy the script into a tmp/scripts/ subdir whose parent has a
    # fresh tests/fixtures/golden/ output area, then run it from there.
    work_root = tmp / "work"
    work_root.mkdir()
    (work_root / "scripts").mkdir()
    (work_root / "tests" / "fixtures" / "golden" / "fixtures").mkdir(parents=True)

    # Copy the generator and its reference so all generated files stay temporary.
    tmp_script = work_root / "scripts" / "generate-golden-corpus.py"
    shutil.copy2(GENERATOR, tmp_script)
    src = work_root / "src" / "seif_protocol_contract"
    src.mkdir(parents=True)
    shutil.copy2(REPO_ROOT / "src/seif_protocol_contract/evidence_frame_v1.py", src)

    proc = subprocess.run(
        [sys.executable, str(tmp_script)],
        capture_output=True, text=True,
    )
    if proc.returncode != 0:
        raise AssertionError(
            f"generator failed: rc={proc.returncode}\nstdout={proc.stdout}\nstderr={proc.stderr}"
        )
    return work_root / "tests" / "fixtures" / "golden"


def test_regenerated_fixture_set_matches_committed(regenerated_corpus: Path) -> None:
    committed = sorted(p.name for p in COMMITTED_FIXTURES.glob("*.json"))
    regenerated = sorted(p.name for p in (regenerated_corpus / "fixtures").glob("*.json"))
    assert committed == regenerated, (
        f"fixture file set diverged:\n  committed: {committed}\n  regenerated: {regenerated}"
    )


def test_each_fixture_bytes_match(regenerated_corpus: Path) -> None:
    """Byte-for-byte equality of every fixture file. This is the immutability gate."""
    diffs: list[str] = []
    for committed in sorted(COMMITTED_FIXTURES.glob("*.json")):
        regen = regenerated_corpus / "fixtures" / committed.name
        if not regen.exists():
            diffs.append(f"{committed.name}: missing in regenerated set")
            continue
        c_hash = _sha256_file(committed)
        r_hash = _sha256_file(regen)
        if c_hash != r_hash:
            diffs.append(f"{committed.name}: committed sha256={c_hash} regenerated sha256={r_hash}")
    assert not diffs, (
        "Fixture immutability VIOLATED (per consumer schema section 6). "
        "If this is intentional, bump manifest.spec_version + regenerate all fixtures. "
        "Differences:\n  " + "\n  ".join(diffs)
    )


def test_manifest_matches_modulo_generation_provenance(regenerated_corpus: Path) -> None:
    """Corpus shape is reproducible; source pins remain historical provenance."""
    committed = json.loads(COMMITTED_MANIFEST.read_text(encoding="utf-8"))
    regen = json.loads((regenerated_corpus / "manifest.json").read_text(encoding="utf-8"))
    for k in (
        "generated_at",
        "generated_by_seif_sha",
        "generated_by_seif_engine_sha",
    ):
        committed.pop(k, None)
        regen.pop(k, None)
    assert committed == regen, (
        "manifest's reproducible fields diverged:\n"
        f"  committed: {committed}\n  regenerated: {regen}"
    )


def test_manifest_source_pins_resolve() -> None:
    """The immutable corpus retains resolvable source revisions as provenance.

    Skips gracefully when sibling repos (seif, seif-engine) are absent — e.g.,
    in cold public checkouts. This is a MAINTAINER-ONLY verification. Protocol
    conformance does not require access to the historical producer source tree.
    """
    manifest = json.loads(COMMITTED_MANIFEST.read_text(encoding="utf-8"))
    sources = {
        "generated_by_seif_sha": REPO_ROOT.parent / "seif",
        "generated_by_seif_engine_sha": REPO_ROOT.parent / "seif-engine",
    }
    for field, repo in sources.items():
        if not repo.exists():
            pytest.skip(
                f"sibling repo {repo.name!r} not present — "
                "source-pin resolution is a maintainer-only check"
            )
        sha = manifest.get(field, "")
        if sha in ("", "not-available"):
            pytest.skip(f"{field} is {sha!r} — no source pin to resolve")
        proc = subprocess.run(
            ["git", "-C", str(repo), "cat-file", "-e", f"{sha}^{{commit}}"],
            capture_output=True,
            text=True,
        )
        assert proc.returncode == 0, (
            f"manifest source pin {field}={sha} is not resolvable in {repo}: "
            f"{proc.stderr.strip()}"
        )
