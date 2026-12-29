# seif-protocol-contract

> **Docs hub:** [`docs/README.md`](docs/README.md) · cold start [`docs/START.md`](docs/START.md) · umbrella [`../docs/README.md`](../docs/README.md)

> The SEIF wire protocol — single source of truth for endpoints, request/response shapes, and behavioral contracts between SEIF clients (CLI, skills, VSCode extension) and SEIF servers (engine, log, hub).

> **Workspace dev docs:** [`../docs/START.md`](../docs/START.md) · hub [`../docs/README.md`](../docs/README.md) · schemas [`../docs/reference/README.md`](../docs/reference/README.md)

**Status:** v0 spec authoring (s102 Phase A, week 1)
**Visibility:** PRIVATE — pending public release once v0 is consumed in CI by `seif/`, `seif-engine/`, `seif-skills/` and the spec has stabilized.
**License:** [MIT](LICENSE)

The C3 [experimental selection vectors](experiments/context-selection/README.md) exercise the local administrative client and both Guru read profiles.

## Why this exists

SEIF has three consumer surfaces (CLI `seif`, skills `seif-provenance`, VSCode extension `seif-vscode-extension`) that all talk to one or two server surfaces (`seif-engine` for sign/verify, `seif-log` for transparency log). Today each pair talks bilaterally with no formal contract:

- `seif` CLI runs the stance/gate in-process (no external dep); talks HTTP to `seif-engine` for sign/verify and to `seif-log` for transparency log entries.
- `seif-skills/seif-provenance` (SKILL.md) talks HTTP POST `/v1/sign` to `seif-engine`.
- `seif-vscode-extension` talks HTTP `/context`, `/agent-init` to `seif-engine`.
- `seif-engine` ingests log entries to `seif-log` over HTTP.

Without a shared contract, a change in `seif-engine.api_v1.sign` can silently break `seif-skills` (Skill is invoked from Claude Code / Cursor / Codex — failure is a confusing user error in someone else's IDE). CI in either repo will pass because each tests against its own pinned mocks.

**This repo is the contract.** It defines:
1. The wire shapes — schemas for requests/responses, error envelopes, headers, URL structure.
2. The behavioral guarantees — idempotency, ordering, retry semantics, auth scoping.
3. A test suite (`tests/`) that any consumer or server can run against an implementation to certify conformance.

## Architectural context

This package is the **D6** decision from the s101 inter-AI architecture debate (`.seif/modules/decision-2026-05-15-product-architecture-final.seif`). It is the dependency contract for:

- D2 (Hybrid auth — OAuth + magic-link + API keys)
- D5 (CLI verbs as primitives)
- D7 (Quota meter — endpoints carry usage envelopes)
- D9 (Inclusion proof endpoint — `/v1/log/proof/{entry_id}`)
- amendment-002 (URL namespacing — `/{user}/{workspace}/v/{evidence_id}`)

The decision file is the *what* and *why*. This repo is the *how*.

## What's in this repo

```
seif-protocol-contract/
├── README.md                 # this file
├── LICENSE                   # MIT
├── .gitignore
├── protocol-spec-v0.md       # the spec (authoritative)
├── docs/                     # documentation hub (START, concepts, guides, reference)
└── tests/                    # contract test suite (skeleton in v0)
    └── README.md             # how to run tests against a candidate implementation
```

## Candidate delivery receipt

The [056 corpus](corpus/056-delivery-receipt-v1.json) pins receipt bytes and independent
offline verification results. The Python reference uses the existing `dev` extra for
Ed25519 verification. Run `pytest tests/test_delivery_receipt_v1.py` after installing
that extra. The candidate schemas live in `seif-schema/experiments/delivery-receipt`.

## Versioning

- **v0** (current) — Phase A spec authoring. Breaking changes allowed; consumers pin to a commit SHA.
- **v1.0** — Phase A exit gate. Frozen wire shapes; consumers pin to a version tag.
- **post-v1.0** — semver. Wire-shape breaks → major bump. Additive changes → minor.

See [`docs/reference/versioning.md`](docs/reference/versioning.md) for the full rules.

## Consumers (Phase A targets)

| Repo | Role | Contract-test integration |
|---|---|---|
| `seif-engine/` | Reference server implementation | `tests/server/*` against running engine in CI |
| `seif/` (the CLI) | Primary client | `tests/client/cli/*` invoking `seif sign`, `seif verify`, etc. against a mock server |
| `seif-skills/` (`seif-provenance` SKILL.md) | HTTP client (skill body) | `tests/client/skill/*` against a mock server, verifying the SKILL.md sign-flow |

Phase A exit criterion (per `.seif/cycles/s102-phase-a-foundation-OPEN.seif`): all three repos run `seif-protocol-contract` tests green in CI against pinned commit.

## How to use this contract (Phase A consumer integration)

```bash
# In a consumer repo, pin to a contract commit:
pip install "seif-protocol-contract @ git+https://github.com/and2carvalho/seif-protocol-contract-public.git@<sha>"

# Run contract tests against your implementation:
python -m seif_protocol_contract.tests --server http://localhost:7331 --auth-token $TOKEN
```

(The above is the v0 design intent — the package layout and test runner are stubbed in v0; package layout lands week 2 of Phase A.)

## Out of scope (v0)

- Webhooks / event delivery (deferred to v2 unless Phase A surfaces a need)
- Bulk endpoints (`/v1/sign/batch`) — covered by retry semantics in v0, batch shape in v1+
- Inter-AI debate endpoints (D8=C, deferred to v2)
- Team-tier multi-tenant org endpoints (D7 split — solo-dev only in Phase A, Org tier v2)

## References

- Decision file: `../.seif/modules/decision-2026-05-15-product-architecture-final.seif`
- Design memo: `../DESIGN-MEMO-2026-05-15-product-architecture.md`
- Cycle: `../.seif/cycles/s102-phase-a-foundation-OPEN.seif`
- Phase A seed: `../.seif/seeds/SEED-s102-2026-05-15.json`

## License

MIT — see [LICENSE](LICENSE).
