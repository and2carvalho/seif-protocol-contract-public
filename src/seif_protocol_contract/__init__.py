"""SEIF wire protocol — spec + conformance test suite (D6, Phase A).

This package distributes the SEIF protocol specification (`protocol-spec-v0.md`
at repo root) alongside a pytest-based test suite that any conforming SEIF
implementation (server or client) can run.

See `tests/README.md` for how the suite is wired into consumer CI.
"""

__version__ = "0.0.1"
SPEC_VERSION = "0.1.0-dev"  # version the tests target; bumps on spec freeze
