# Wire spec

Authoritative document: [`protocol-spec-v0.md`](../protocol-spec-v0.md) — **v0.4 draft** (s149 engine-mediated paid verbs).

## Scope

Defines HTTP wire shapes for:

- **seif-engine** — sign, verify, auth, sync, quota, workspaces
- **seif-log** — transparency log §5 (proof, STH, consistency)

## Major sections

| § | Topic |
|---|-------|
| 1 | Scope and non-scope |
| 2 | Conventions (URL, headers, errors, idempotency, rate limits) |
| 3 | D2 hybrid auth (OAuth, magic-link, API keys, `/v1/auth/me`) |
| 4 | Provenance plane (`/v1/sign`, namespaced evidence) |
| 5 | Transparency log (D9-C) |
| 6 | Quota and rate limits (D7) |
| 7 | Workspace endpoints (amendment-002) |
| 8 | Schemas |
| 9 | Versioning |
| 11 | Engine-mediated paid verbs (sync, watermark, stream) |

Full outline: [`../reference/spec-sections.md`](../reference/spec-sections.md)

## Stability

> **v0.x:** no stability promise. Pin to commit SHA.
> **v1.0:** Phase A exit — frozen wire shapes, semver thereafter.

## Relationship to umbrella specs

| Umbrella doc | Relationship |
|--------------|--------------|
| [`../../docs/SEIF-ENVELOPE-v1-SPEC.md`](../../docs/SEIF-ENVELOPE-v1-SPEC.md) | On-disk format (ratified) |
| [`../../docs/PUSH-PULL-CLONE.md`](../../docs/PUSH-PULL-CLONE.md) | Sync semantics (§11 detail) |
| [`../../seif-engine/docs/reference/openapi.md`](../../seif-engine/docs/reference/openapi.md) | Engine OpenAPI subset |

## Meta tests

`tests/test_spec_meta.py` validates structural invariants in the markdown spec itself (TOC anchors, required sections).
