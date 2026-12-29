# seif-protocol-contract — documentation hub

Central index for **seif-protocol-contract** — the cross-language **wire contract** between SEIF clients (Go CLI, dev-tool, extension, skills) and servers (engine, log).

## Start here

| Audience | Path |
|----------|------|
| **Cold start** | [`START.md`](START.md) |
| **Wire spec** | [`concepts/wire-spec.md`](concepts/wire-spec.md) |
| **Golden corpus** | [`concepts/golden-corpus.md`](concepts/golden-corpus.md) |
| **SEIF-ENVELOPE-v1** | [`concepts/envelope-v1.md`](concepts/envelope-v1.md) |
| **Run contract tests** | [`guides/run-contract-tests.md`](guides/run-contract-tests.md) |
| **Fixtures layout** | [`reference/fixtures-layout.md`](reference/fixtures-layout.md) |
| **Versioning** | [`reference/versioning.md`](reference/versioning.md) |
| **Consumer parity** | [`PARITY.md`](PARITY.md) |

## Concepts

| Doc | Topic |
|-----|-------|
| [`concepts/README.md`](concepts/README.md) | Index |
| [`concepts/wire-spec.md`](concepts/wire-spec.md) | `protocol-spec-v0.md` v0.4 |
| [`SYNC-MANIFEST-v0.5.md`](SYNC-MANIFEST-v0.5.md) | **Push manifest v0.5** (normative over §11.1.1 buckets) |
| [`schemas/SEIF-COMPOSE-v1.json`](schemas/SEIF-COMPOSE-v1.json) | Pod manifest schema |
| [`concepts/golden-corpus.md`](concepts/golden-corpus.md) | Evidence + envelope parity vectors |
| [`concepts/envelope-v1.md`](concepts/envelope-v1.md) | SCOPE_V3 fingerprint, reference impl |

## Guides

| Doc | Topic |
|-----|-------|
| [`guides/run-contract-tests.md`](guides/run-contract-tests.md) | Server + client test slices |
| [`guides/regenerate-corpus.md`](guides/regenerate-corpus.md) | Golden fixture generators |

## Reference

| Doc | Topic |
|-----|-------|
| [`reference/spec-sections.md`](reference/spec-sections.md) | protocol-spec-v0.md outline |
| [`reference/fixtures-layout.md`](reference/fixtures-layout.md) | golden/ + envelope/ trees |
| [`reference/versioning.md`](reference/versioning.md) | v0 → v1.0 policy |
| [`schemas/SEIF-TEAM-CHARTER-v1.json`](schemas/SEIF-TEAM-CHARTER-v1.json) | Owner-signed tenant-scoped charter, team declaration, and receipt shapes; candidate corpus 080 |
| [`WORKSPACE-FILE-CAPABILITY-v1-proposal.md`](WORKSPACE-FILE-CAPABILITY-v1-proposal.md) | Acceptance candidate for `workspace.file.write`; schema and conformance vectors in `schemas/` and `vectors/`; Engine integration pending |
| [`../protocol-spec-v0.md`](../protocol-spec-v0.md) | Authoritative HTTP spec |
| [`../docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md`](../docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md) | Frozen envelope spec |

## Umbrella links

| Doc | Relevance |
|-----|-----------|
| [`../../docs/SEIF-ENVELOPE-v1-SPEC.md`](../../docs/SEIF-ENVELOPE-v1-SPEC.md) | Ratified envelope |
| [`../../docs/PUSH-PULL-CLONE.md`](../../docs/PUSH-PULL-CLONE.md) | Sync wire (§11) |
| [`../../seif-engine/docs/reference/openapi.md`](../../seif-engine/docs/reference/openapi.md) | Engine OpenAPI subset |
| [`../../seif-cli/tests/golden/README.md`](../../seif-cli/tests/golden/README.md) | Go consumer contract |

## Important

This repo is **build/test-time only** — not a runtime service. Consumers pin commit SHA in CI.

## Learning paths

**Path A — Server author:** wire-spec → run-contract-tests (server slice)

**Path B — CLI author:** golden-corpus → PARITY → Go parity tests

**Path C — Envelope author:** envelope-v1 → regenerate-corpus
