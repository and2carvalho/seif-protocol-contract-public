# Protocol contract parity

Cross-product matrix for wire-shape conformance.

## Spec authority

| Artifact | Status | Scope |
|----------|--------|-------|
| `protocol-spec-v0.md` | v0.4 draft | HTTP engine + log |
| `docs/SYNC-MANIFEST-v0.5.md` | **LIVE** | Push manifest `entries[]` + `nucleus.parent` |
| `docs/schemas/SEIF-COMPOSE-v1.json` | **LIVE** | Pod manifest (orchestration over §11) |
| `docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md` | **FROZEN** | On-disk `.seif` fingerprint |
| `tests/fixtures/golden/` | 50 vectors | Evidence canonicalization |
| `tests/fixtures/envelope/` | 12 vectors | Envelope v1 SCOPE_V3 |

## Consumer CI integration

| Repo | Workflow | Slice |
|------|----------|-------|
| `seif-engine` | `contract-tests.yml` | `tests/server/*` |
| `seif/` (dev-tool) | CLI CI | Client emission |
| `seif-cli` | Go parity | Sibling path tests (skip if absent) |
| `seif-skills` | _(planned)_ | `tests/client/skill/*` |

Pin contract commit SHA in consumer `pyproject.toml` or CI env.

## Endpoint coverage (server tests)

| Spec § | Endpoint | Test file |
|--------|----------|-----------|
| §3 | `/v1/auth/*` | `test_auth.py` |
| §4.1 | `POST /v1/sign` | `test_sign.py` |
| §4.2 | `GET …/evidence/{id}` | `test_evidence.py` |
| §5 | `/v1/log/proof/{id}` | `test_log_proof.py` |
| §6 | `/v1/quota/*` | `test_quota.py` |
| §7 | Workspace creation | `test_workspace.py` |
| §11 sync push | `POST /v1/sync` manifest v0.5 | `tests/test_sync_manifest_v05.py` |
| §11 pod | compose → `/v1/sync` (no `/v1/compose`) | `tests/test_compose_contract.py` |
| §11 read | `GET /v1/sync/head`, manifest, blob | _(engine integration; see SYNC-MANIFEST-v0.5)_ |
| §11 watermark/stream | _(engine integration)_ | — |

## Go CLI mapping

Go tests in `seif-cli/tests/golden/` mirror evidence corpus where applicable.

Engine HTTP mapping: [`../../seif-engine/docs/PARITY.md`](../../seif-engine/docs/PARITY.md)

Extension mapping: [`../../seif-vscode-extension/docs/PARITY.md`](../../seif-vscode-extension/docs/PARITY.md)

Log mapping: [`../../seif-log/docs/PARITY.md`](../../seif-log/docs/PARITY.md)

## Reference implementation

| Component | Location |
|-----------|----------|
| Envelope v1 | `src/seif_protocol_contract/envelope_v1.py` |
| Engine | `seif-engine/` (reference server) |
| Log | `seif-log/` (transparency §5) |

## Stability

v0.x: pin to commit SHA. v1.0 exit gate: frozen wire shapes + semver. See [`reference/versioning.md`](reference/versioning.md).
