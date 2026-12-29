# Spec sections

Outline of [`protocol-spec-v0.md`](../protocol-spec-v0.md) v0.4.

## §1 Scope and non-scope

HTTP wire shapes for engine + log. Excludes WebSocket hub, webhooks, batch sign (v0), org multi-tenant (v2).

## §2 Conventions

- 2.1 URL structure and namespacing
- 2.2 Authentication context
- 2.3 Common headers
- 2.4 Error envelope
- 2.5 Idempotency
- 2.6 Rate limit headers (D7)

## §3 Authentication — D2 hybrid

- 3.1 OAuth (GitHub)
- 3.2 Magic-link (email)
- 3.3 API keys
- 3.4 `GET /v1/auth/me`

## §4 Provenance plane

- 4.1 `POST /v1/sign`
- 4.2 `GET /v1/{user}/{workspace}/evidence/{evidence_id}`
- 4.3 Verify HTML surface

## §5 Transparency log (D9-C)

- Inclusion proof, STH, consistency, public fetch
- Implemented in `seif-log`

## §6 Quota and rate limits (D7)

Enforce-from-day-1 headers + quota endpoints.

## §7 Workspace endpoints

amendment-002 namespacing, slug uniqueness.

## §8 Schemas

Shared JSON schema definitions.

## §9 Versioning and evolution

v0 pin → v1.0 freeze policy.

## §10 Open issues / TBD

Tracked gaps before v1.0.

## §11 Engine-mediated paid verbs (s149)

- 11.1 `POST /v1/sync`
- 11.2 `POST /v1/watermark/envelope`
- 11.3 `GET /v1/stream` (SSE)
- 11.4 Shared concerns

Cross-ref: [`../../docs/PUSH-PULL-CLONE.md`](../../docs/PUSH-PULL-CLONE.md)
