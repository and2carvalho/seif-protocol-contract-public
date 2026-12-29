# Corpus 080 — team charter v1

`index.json` is the source of truth for the standalone, cross-document, and
delegation vectors. Every JSON artifact in this directory must be referenced by
that index and validated by `tests/test_team_charter_v1.py`.

The `test_only_trust_anchors` entry exists only so independent implementations
can reproduce the signature vectors. It is not an operational trust anchor and
must never be used to validate a deployed charter.

This candidate corpus remains outside the protocol v0.1 conformance baseline
until a separate promotion decision.
