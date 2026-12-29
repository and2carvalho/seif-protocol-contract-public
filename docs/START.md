# seif-protocol-contract — cold start

≈10 minutes to run spec-meta tests and understand the contract layout.

## 1. What this repo is

**Not a runtime service.** This is the cross-language wire contract between SEIF clients and servers:

| Consumer | Server tested |
|----------|---------------|
| `seif-cli` (Go) | Engine + log HTTP |
| `seif/` dev-tool | CLI emission shapes |
| `seif-skills` | SKILL.md sign flow |
| `seif-engine` CI | Server slice |
| `seif-vscode-extension` | _(Phase B client tests)_ |

Authoritative spec: [`protocol-spec-v0.md`](../protocol-spec-v0.md) (v0.4 draft)

Frozen envelope: [`docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md`](../docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md)

## 2. Prerequisites

| Requirement | Notes |
|-------------|-------|
| Python 3.11+ | Test runner |
| Optional running engine | For `tests/server/` |
| Optional `seif` on PATH | For `tests/client/cli/` |

## 3. Install

```bash
cd seif-protocol-contract
pip install -e ".[dev]"
```

## 4. Run spec-meta (no server)

```bash
pytest tests/test_spec_meta.py -v
```

Validates markdown structural invariants in `protocol-spec-v0.md`.

## 5. Run server contract tests

```bash
export SEIF_CONTRACT_BASE_URL=http://localhost:7331
export SEIF_CONTRACT_API_KEY="$(cat ~/.seif/api-keys/test-workspace.key)"
pytest tests/server/ -v
```

Tests auto-skip when env vars absent. See [`guides/run-contract-tests.md`](guides/run-contract-tests.md).

## 6. Golden corpus

50 evidence vectors + 12 envelope vectors in `tests/fixtures/`. See [`concepts/golden-corpus.md`](concepts/golden-corpus.md).

## 7. Next steps

| Goal | Doc |
|------|-----|
| Wire spec overview | [`concepts/wire-spec.md`](concepts/wire-spec.md) |
| Envelope v1 | [`concepts/envelope-v1.md`](concepts/envelope-v1.md) |
| Consumer parity | [`PARITY.md`](PARITY.md) |
| Versioning policy | [`reference/versioning.md`](reference/versioning.md) |
