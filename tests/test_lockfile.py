"""Checks that uv.lock exists, parses cleanly, and covers pyproject.toml dependencies."""

from __future__ import annotations

import re
from pathlib import Path

try:
    import tomllib
except ModuleNotFoundError:  # pragma: no cover - Python 3.10 fallback
    import tomli as tomllib  # type: ignore[no-redef]

ROOT = Path(__file__).resolve().parents[1]
PYPROJECT = ROOT / "pyproject.toml"
UV_LOCK = ROOT / "uv.lock"

_NAME_RE = re.compile(r"^\s*([A-Za-z0-9][A-Za-z0-9._-]*)")
_GIT_PIN_RE = re.compile(r"#[0-9a-f]{40}$")


def _normalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def _declared_packages(pyproject: dict) -> set[str]:
    project = pyproject.get("project", {})
    names: set[str] = set()
    if "name" in project:
        names.add(_normalize(project["name"]))
    for req in project.get("dependencies", []):
        match = _NAME_RE.match(req)
        if match:
            names.add(_normalize(match.group(1)))
    for group in project.get("optional-dependencies", {}).values():
        for req in group:
            match = _NAME_RE.match(req)
            if match:
                names.add(_normalize(match.group(1)))
    return names


def test_uv_lock_covers_pyproject_dependencies() -> None:
    assert UV_LOCK.is_file(), f"missing lockfile: {UV_LOCK}"
    pyproject = tomllib.loads(PYPROJECT.read_text(encoding="utf-8"))
    lock = tomllib.loads(UV_LOCK.read_text(encoding="utf-8"))

    assert isinstance(lock.get("version"), int)
    packages = lock.get("package", [])
    assert packages, "uv.lock must contain locked packages"

    locked_names = {_normalize(pkg["name"]) for pkg in packages if "name" in pkg}
    declared = _declared_packages(pyproject)
    missing = sorted(declared - locked_names)
    assert missing == [], f"dependencies declared in pyproject.toml missing from uv.lock: {missing}"

    for pkg in packages:
        src = pkg.get("source", {})
        if "virtual" in src or "editable" in src:
            continue
        if "git" in src:
            assert _GIT_PIN_RE.search(src["git"]), f"git source not pinned to 40-hex commit: {pkg['name']} -> {src['git']}"
            continue
        sdist_hash = str((pkg.get("sdist") or {}).get("hash", ""))
        wheel_hashes = [str(w.get("hash", "")) for w in (pkg.get("wheels") or [])]
        assert sdist_hash.startswith("sha256:") or any(h.startswith("sha256:") for h in wheel_hashes), (
            f"package lacks sha256 hash in uv.lock: {pkg['name']}"
        )
