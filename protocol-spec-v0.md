# SEIF Protocol Spec — v1.0-rc (reconciled with seif-protocol)

> **Status:** `v1.0-rc` (`c20-decision-2026-12-28-sweep-lote-1` #9, rules 20 and 32 — promoted from `DRAFT v0.5`, reconciled with `seif-protocol` and pinned by commit SHA until the c20 final pass; supersedes v0.4 s149). Tag-based freeze ships in the c20 final release pass.
>
> **Sync push manifest (v0.5) — normative HERE:** §11.1.1 below carries the live v0.5 shape (`entries[]` + `nucleus`). The former side-doc [`docs/SYNC-MANIFEST-v0.5.md`](docs/SYNC-MANIFEST-v0.5.md) is now a redirect stub. JSON Schema: [`docs/schemas/sync-manifest-v0.5.json`](docs/schemas/sync-manifest-v0.5.json). Implemented by `seif-engine`, Python `seif --push` / `--compose push`, and Go `seif push`. The v0.6 incremental extension (delta push) is documented separately in [`docs/SYNC-MANIFEST-v0.6.md`](docs/SYNC-MANIFEST-v0.6.md).
> **Authoritative source:** this file. Decision file `.seif/modules/decision-2026-05-15-product-architecture-final.seif` is the *what/why*; this file is the *how*.
> **Audience:** server implementers (`seif-engine`, `seif-log`), client implementers (`seif-cli` Go binary per `DESIGN-MEMO-2026-05-17-seif-cli-go-rewrite.md`, `seif-skills` SKILL.md, `seif-vscode-extension`).
> **Stability promise (v0.x):** none. Pin to commit SHA. Tag-based stability ships at v1.0 (Phase A exit).
> **§11 anchor memo:** `DESIGN-MEMO-2026-05-18-s149-engine-mediated-paid-verbs.md` (RATIFIED 2026-05-18, Q-OWNER-1..8 locked).

---

## Table of contents

1. [Scope and non-scope](#1-scope-and-non-scope)
2. [Conventions](#2-conventions)
   - 2.1 [URL structure and namespacing](#21-url-structure-and-namespacing)
   - 2.2 [Authentication context](#22-authentication-context)
   - 2.3 [Common headers](#23-common-headers)
   - 2.4 [Error envelope](#24-error-envelope)
   - 2.5 [Idempotency](#25-idempotency)
   - 2.6 [Rate limit headers (D7)](#26-rate-limit-headers-d7)
3. [Authentication — D2 hybrid](#3-authentication--d2-hybrid)
   - 3.1 [OAuth (GitHub)](#31-oauth-github)
   - 3.2 [Magic-link (email, primary-grade per s102 owner answer)](#32-magic-link-email-primary-grade-per-s102-owner-answer)
   - 3.3 [API keys (self-serve, login-gated)](#33-api-keys-self-serve-login-gated)
   - 3.4 [Identity envelope (`GET /v1/auth/me`)](#34-identity-envelope-get-v1authme)
4. [Provenance plane](#4-provenance-plane)
   - 4.1 [POST /v1/sign](#41-post-v1sign)
   - 4.2 [GET /v1/{user}/{workspace}/evidence/{evidence_id}](#42-get-v1userworkspaceevidenceevidence_id)
   - 4.3 [Verify HTML (`verify.seifprotocol.com/{user}/{workspace}/v/{evidence_id}`)](#43-verify-html)
5. [Transparency log (D9-C, cache-backed CT)](#5-transparency-log-d9-c-cache-backed-ct)
6. [Quota and rate limits (D7 enforce-from-day-1)](#6-quota-and-rate-limits-d7-enforce-from-day-1)
7. [Workspace endpoints (amendment-002 namespacing)](#7-workspace-endpoints-amendment-002-namespacing)
8. [Schemas](#8-schemas)
9. [Versioning and evolution](#9-versioning-and-evolution)
10. [Open issues / TBD](#10-open-issues--tbd)
11. [Engine-mediated paid verbs (s149)](#11-engine-mediated-paid-verbs-s149)
    - 11.1 [POST /v1/sync](#111-post-v1sync)
    - 11.2 [POST /v1/watermark/envelope](#112-post-v1watermarkenvelope)
    - 11.3 [GET /v1/stream (SSE)](#113-get-v1stream-sse)
    - 11.4 [Shared concerns (auth, abuse caps, error envelope)](#114-shared-concerns)
    - 11.5 [POST /v1/assets/resolve (G07)](#115-post-v1assetsresolve-g07)
12. [Inbox — A20 HTTP substrate (s263)](#12-inbox--a20-http-substrate-s263)
    - 12.1 [Resource shape](#121-resource-shape)
    - 12.2 [Endpoints](#122-endpoints)
    - 12.3 [Auth model](#123-auth-model)
    - 12.4 [Cross-transport watermark dedup](#124-cross-transport-watermark-dedup)
    - 12.5 [Retention](#125-retention)
    - 12.6 [Payload cap (1 MiB)](#126-payload-cap-1-mib)
    - 12.7 [Pod scope](#127-pod-scope)
    - 12.8 [Schemas](#128-schemas)
    - 12.9 [Errors](#129-errors)

---

## 1. Scope and non-scope

### In scope (v0)
- Wire shapes for HTTP request/response on `seif-engine` and `seif-log` surfaces.
- Authentication flows (D2 hybrid: GitHub OAuth + email magic-link + API keys).
- Provenance lifecycle: sign → store → verify, with log inclusion proof rendered inline.
- URL namespacing per amendment-002 (`/{user}/{workspace}/v/{evidence_id}`).
- Quota meter envelope (D7 enforce headers + endpoints).
- Behavioral guarantees: idempotency, ordering, retry, scoping.

### Out of scope (v0.1)
- ~~WebSocket / SSE protocols (`/resonance/stream`, `/v1/hub/*`)~~ — **RESOLVED v0.1**: SSE streaming for `seif stream` is now defined in §11.3. WebSocket variants remain out of scope (deferred to v1+ if owner-driven bidirectional need surfaces). `/v1/hub/*` remains out of scope (separate hub-distribution memo TBD).
- Webhook delivery, event subscriptions — deferred.
- Batch endpoints (`/v1/sign/batch`) — single-sign + retry semantics in v0; batch shape v1+.
- Inter-AI debate endpoints (D8=C, deferred to v2).
- Team/org multi-tenant endpoints (D7 split — solo-dev only in Phase A; Org tier in v2).
- Inclusion-proof Merkle-tree-head sync API for external CT monitors — Phase A delivers the cache-backed shape; Phase C delivers the full CT-monitor sync surface.

---

## 2. Conventions

### 2.1 URL structure and namespacing

Per `.seif/modules/decision-2026-05-15-product-architecture-final.seif` amendment-002 (`url_namespacing_scheme_refinement`), all SaaS URLs follow:

```
seifprotocol.com/{user}/{workspace}                      # workspace home (HTML)
seifprotocol.com/{user}/{workspace}/v/{evidence_id}      # canonical verify (HTML)
seifprotocol.com/v/{evidence_id}                         # short form; either renders directly or 302→canonical
seifprotocol.com/{user}/{workspace}/log                  # workspace-filtered log (HTML)
seifprotocol.com/log                                     # flat-global CT-Merkle log (HTML + RFC-6962 endpoints)

api.seifprotocol.com/v1/{user}/{workspace}/<resource>    # namespaced JSON API
api.seifprotocol.com/v1/<global resource>                # global JSON API (auth, log, /sign)
```

- `{user}` is a slug: GitHub handle (`and2carvalho`) for GitHub-OAuth users; email-derived sanitized slug for magic-link users (e.g., `andre-carvalho` from `andre@example.com`, suffixed by short hash on collision).
- `{workspace}` is a per-user-scoped slug chosen at workspace registration (collision-scoped to user: `acme/proj-x` and `bob/proj-x` coexist).
- `{evidence_id}` is the 16-hex SEIF evidence ID (`ev_<16hex>`); globally unique across SaaS scope.
- Short verify URLs `/v/{evidence_id}` accept any evidence and render directly with an explicit owner banner ("Owned by /{user}/{workspace}"). This avoids the 302 hop for social-card preview, per amendment-002 open question default.

**Self-hosted instances** generate their own `{host}/{user}/{workspace}` URLs and never collide with managed SaaS (different host).

### 2.2 Authentication context

Every authenticated request carries an `Authorization` header. Three forms (per D2=D hybrid):

```
Authorization: Bearer <oauth_session_token>     # OAuth session (cookie-equivalent)
Authorization: Bearer <magic_link_session>      # magic-link session token
Authorization: Bearer <api_key>                 # API key (long-lived, self-serve)
```

The server resolves the token to an identity envelope:

```json
{
  "auth_method": "oauth_github" | "magic_link" | "api_key",
  "user_id": "u_<uuid>",
  "principal_id": "<owner_uuid> | null",
  "user_slug": "and2carvalho",
  "workspaces": [
    {"workspace_id": "ws_<uuid>", "workspace_slug": "proj-x", "role": "owner"}
  ],
  "scopes": ["sign", "verify", "log:read"],
  "expires_at": "2026-05-22T12:00:00Z"
}
```

`principal_id` is the grants-plane UUID (`engine.users.owner_id`) for membership resolution (`POST /v1/resolve-access`, grant CRUD). It is `null` when the bearer resolves to an identity with no `engine.users` row (identity-only callers). Additive field — older clients ignore it.

Resource-scoped requests (those with `/{user}/{workspace}/` in the path) MUST verify the authenticated identity owns or is a member of the named workspace; otherwise return `404 Not Found` (to avoid revealing existence) or `403 Forbidden` (when explicit denial is clearer — server choice, document per endpoint).

### 2.3 Common headers

| Header | Direction | Purpose |
|---|---|---|
| `Authorization: Bearer <token>` | request | Auth context (see 2.2) |
| `X-Seif-Workspace-Id` | request (optional) | Disambiguate workspace if not in URL (rare; used by `seif sign` flag form during transition) |
| `X-Seif-Client` | request | Client identifier: `seif-cli/0.8.0`, `seif-skill/1.0.0`, `seif-vscode/0.6.0` |
| `Idempotency-Key` | request | Client-generated UUID for safe retry (canonical, RFC-aligned; see 2.5) |
| `X-Seif-Idempotency-Key` | request | **Deprecated** (v0.5) alias of `Idempotency-Key`, accepted during the transition window (see 2.5) |
| `X-Request-Id` | response | Server-generated request ID for log correlation |
| `X-Seif-Quota-Limit` | response | Tier ceiling for the resource scope (D7) |
| `X-Seif-Quota-Remaining` | response | Remaining count in current window |
| `X-Seif-Quota-Reset` | response | Unix epoch when the window resets |
| `X-Seif-Spec-Version` | response | Spec version the server claims to implement (e.g., `0.1.0-rc.3`) |

### 2.4 Error envelope

All errors return JSON of shape:

```json
{
  "error": {
    "code": "evidence_not_found",
    "message": "Evidence ev_a1b2c3d4 not found in workspace and2carvalho/proj-x.",
    "request_id": "req_<uuid>",
    "details": { /* optional, error-specific */ }
  }
}
```

Error codes are stable strings (snake_case). HTTP status code maps:

| Status | Class | Example codes |
|---|---|---|
| 400 | Client error — malformed | `invalid_request`, `schema_validation_failed`, `missing_idempotency_key` |
| 401 | Auth — missing/expired | `auth_required`, `token_expired`, `token_revoked` |
| 403 | Auth — insufficient scope | `workspace_not_owned`, `scope_missing`, `tier_required` |
| 404 | Not found | `evidence_not_found`, `workspace_not_found`, `user_not_found` |
| 409 | Conflict / idempotency collision | `workspace_slug_taken`, `idempotency_key_replayed_with_different_body` |
| 422 | Semantic | `evidence_signature_invalid`, `payload_too_large` |
| 429 | Rate limit | `quota_exceeded`, `rate_limited` |
| 500 | Server | `internal_error` (no details exposed) |

### 2.5 Idempotency

POST endpoints that have side effects (notably `/v1/sign`) accept an idempotency key. The **canonical** header is `Idempotency-Key` (RFC-aligned, per `draft-ietf-httpapi-idempotency-key-header`). Server behavior:

- Store the (key, request hash, response) tuple for 24h.
- If key reused with **same** request hash: return the cached response (200/201 with `X-Seif-Idempotent-Replay: true`).
- If key reused with **different** request hash: return 409 `idempotency_key_replayed_with_different_body`.
- If key omitted: server processes the request fresh; client cannot safely retry on network errors.

Clients SHOULD send an idempotency key on every `/v1/sign` to allow safe retry, and starting v0.5.0 SHOULD emit the canonical `Idempotency-Key` header.

**v0.5 transition (header naming):** `Idempotency-Key` is the single canonical header name across the entire protocol surface, unifying the §2.5 legacy paths with the §11 paid-verb paths (which already specified `Idempotency-Key`). The legacy `X-Seif-Idempotency-Key` header is **deprecated** as of v0.5. During the v0.5 transition window servers MUST continue to accept `X-Seif-Idempotency-Key` and treat it as an alias of `Idempotency-Key`. **If both headers are present, the canonical `Idempotency-Key` value wins** and `X-Seif-Idempotency-Key` is ignored. Removal of the legacy alias is deferred to a future major version.

### 2.6 Rate limit headers (D7)

Every response (including 200) includes `X-Seif-Quota-Limit` / `X-Seif-Quota-Remaining` / `X-Seif-Quota-Reset`. When `429 quota_exceeded` is returned, the response body includes:

```json
{
  "error": {
    "code": "quota_exceeded",
    "message": "Free-tier sign quota exhausted (100/100 today). Resets at 2026-05-16T00:00:00Z.",
    "details": {
      "resource": "sign",
      "tier": "free",
      "limit": 100,
      "used": 100,
      "reset_at": "2026-05-16T00:00:00Z",
      "upgrade_url": "https://seifprotocol.com/account/billing"
    }
  }
}
```

Per s102 cycle-open D7 answer: enforce active from Phase A day 1.

---

## 3. Authentication — D2 hybrid

Three auth methods coexist. All issue/accept the same identity envelope (§2.2).

### 3.1 OAuth (GitHub)

#### Initiate
```http
GET /v1/auth/oauth/github/start?return_to=<url>
```

Server redirects (302) to GitHub OAuth consent. `return_to` is validated against an allowlist (suite + CLI loopback `http://localhost:<port>/oauth/callback`).

#### Callback
```http
GET /v1/auth/oauth/github/callback?code=<code>&state=<state>
```

Server exchanges `code` with GitHub, creates/finds user (keyed on `github_id`), issues a session token, and either:
- (Browser flow) redirects to `return_to` with `Set-Cookie: seif_session=<token>; HttpOnly; Secure; SameSite=Lax`
- (CLI loopback flow) redirects to `http://localhost:<port>/oauth/callback#token=<token>` for the CLI to capture

Identity provisioning:
- `user_slug` = GitHub handle (`and2carvalho`); reserved slugs (`account`, `log`, `v`, `api`, `verify`, `admin`, `support`) are rejected — user must pick alternative or contact support.

### 3.2 Magic-link (email, primary-grade per s102 owner answer)

Per s102 cycle-open D2 answer: this is a full primary-grade auth path, not a scaffold. Implementation: **Resend** for delivery (resolved s103, see tbd-08 below), with bounce handling via Resend's Svix-based webhooks and rate-limit per §6.

Resend delivery contract:
- Endpoint: `POST https://api.resend.com/emails` (server-side; key in `RESEND_API_KEY`).
- From: `auth@seifprotocol.com` (verified domain; SPF/DKIM/DMARC pre-configured).
- Subject: `Sign in to SEIF Protocol`.
- Body: text + HTML alternatives; HTML omits tracking pixels (privacy default).
- Bounce/complaint: Resend posts `email.bounced` / `email.complained` events to `POST /v1/auth/magic-link/webhook` (Svix-signed; secret in `RESEND_WEBHOOK_SECRET`). Server flags the email per §6 rate-limit cool-off rules.
- Free-tier budget: 3,000 emails/month, 100/day. Paid tier ($20/month) → 50k/month. Phase A targets free tier; D7 quota meter raises an alert before budget exhaustion.

#### Request link
```http
POST /v1/auth/magic-link/request
Content-Type: application/json

{
  "email": "andre@example.com",
  "return_to": "https://seifprotocol.com/account"
}
```

Response (always 200, even if email not registered — anti-enumeration):
```json
{ "sent": true, "expires_in_seconds": 900 }
```

Server stores `magic_link_request(email, token_hash, expires_at, return_to)`. Token is a 256-bit random URL-safe string. Email delivered with link:
```
https://seifprotocol.com/auth/magic-link/verify?token=<token>&return_to=<url>
```

Rate limits (D7): per-email 1 request/minute, 5 requests/hour. Bounce → email flagged for 24h cool-off.

#### Verify link
```http
GET /v1/auth/magic-link/verify?token=<token>&return_to=<url>
```

Server validates token (single-use, exp ≤ 15min), provisions or finds the user (keyed on email), issues a session token, redirects to `return_to` (browser flow) or shows token (CLI loopback flow).

Identity provisioning for magic-link users:
- `user_slug` = sanitized email local-part (`andre@example.com` → `andre`); collision → suffix short hash (`andre-x7a3`).

### 3.3 API keys (self-serve, login-gated)

Requires a prior OAuth or magic-link session.

#### Create
```http
POST /v1/auth/api-keys
Authorization: Bearer <session_token>
Content-Type: application/json

{
  "label": "ci-prod",
  "scopes": ["sign", "verify"],
  "workspace_id": "ws_<uuid>"
}
```

Response (201):
```json
{
  "key_id": "key_<uuid>",
  "label": "ci-prod",
  "scopes": ["sign", "verify"],
  "workspace_id": "ws_<uuid>",
  "created_at": "2026-05-15T12:00:00Z",
  "expires_at": null,
  "secret": "sk_live_<64-char-base62>"
}
```

The `secret` is returned **only once**. Server stores `sha256(secret)`. Subsequent reads return everything except `secret`.

#### List / revoke
```http
GET /v1/auth/api-keys
DELETE /v1/auth/api-keys/{key_id}
```

### 3.4 Identity envelope (`GET /v1/auth/me`)

Resolves the bearer token in the request to the canonical identity envelope (§2.2). Used by the CLI (`seif workspace`, `seif whoami`) and the engine self-test in D2.

#### Request
```http
GET /v1/auth/me
Authorization: Bearer <token>
```

Any of the three auth forms in §2.2 is accepted (OAuth session, magic-link session, API key).

#### Response (200)
```json
{
  "auth_method": "oauth_github" | "magic_link" | "api_key",
  "user_id": "u_<uuid>",
  "principal_id": "<owner_uuid> | null",
  "user_slug": "and2carvalho",
  "workspaces": [
    {"workspace_id": "ws_<uuid>", "workspace_slug": "proj-x", "role": "owner"}
  ],
  "scopes": ["sign", "verify", "log:read"],
  "expires_at": "2026-05-22T12:00:00Z"
}
```

`principal_id` is the grants-plane UUID (`engine.users.owner_id`) for membership resolution (`POST /v1/resolve-access`, grant CRUD). It is `null` when the bearer resolves to an identity with no `engine.users` row (identity-only callers). Additive field — older clients ignore it.

The response body is the §2.2 envelope verbatim. `expires_at` is `null` for non-expiring API keys.

#### Errors
- `401 auth_required` — no `Authorization` header.
- `401 token_expired` — token recognized but past its TTL.
- `401 token_revoked` — token recognized but revoked (key deleted, session signed out).

---

## 4. Provenance plane

### 4.1 POST /v1/sign

The core wedge endpoint. Signs a payload with the workspace key, returns evidence ID + verify URL + log inclusion proof (or proof-pending state).

#### Request
```http
POST /v1/sign
Authorization: Bearer <token>
Content-Type: application/json
Idempotency-Key: <uuid>          // canonical (v0.5); legacy X-Seif-Idempotency-Key still accepted

{
  "workspace_id": "ws_<uuid>",         // OR omit and derive from token if token is workspace-scoped
  "artifact": {
    "kind": "diff" | "file" | "module" | "evidence_frame",
    "content_type": "text/plain" | "application/x-git-diff" | "application/json",
    "content": "<base64 or utf8>",     // server signs the canonical hash
    "metadata": { /* arbitrary; included in canonical hash */ }
  },
  "classification": "PUBLIC" | "INTERNAL" | "CONFIDENTIAL",   // affects log visibility (PUBLIC → flat-global log; others → owner-scoped)
  "anchor_to_bitcoin": false           // optional; if true, server enqueues OTS publication
}
```

Constraints:
- `content` ≤ 1 MiB (v0). Larger payloads: client signs locally and POSTs only the canonical hash + metadata (see `kind: evidence_frame`).
- `classification: PUBLIC` requires `auth_method != api_key` for the first PUBLIC sign of a workspace (anti-spam: human-in-the-loop on first public emission). Subsequent PUBLIC signs from API key allowed.

#### Response (201 Created)
```json
{
  "evidence_id": "ev_<16hex>",
  "canonical_hash": "<sha256_hex>",
  "signature": "<ed25519_sig_hex>",
  "public_key_id": "pk_<short>",
  "signed_at": "2026-05-15T12:34:56Z",
  "workspace": {
    "user_slug": "and2carvalho",
    "workspace_slug": "proj-x"
  },
  "urls": {
    "canonical": "https://seifprotocol.com/and2carvalho/proj-x/v/<evidence_id>",
    "short": "https://seifprotocol.com/v/<evidence_id>",
    "api_evidence": "https://api.seifprotocol.com/v1/and2carvalho/proj-x/evidence/<evidence_id>"
  },
  "log": {
    "status": "logged" | "pending" | "skipped",
    "entry_id": "log_<uuid>" | null,
    "tree_size": 47291 | null,
    "inclusion_proof": { /* see §5; included inline when status == logged */ }
  },
  "quota": {
    "tier": "free" | "pro" | "enterprise",
    "limit": 100,
    "used": 17,
    "reset_at": "2026-05-16T00:00:00Z"
  },
  "bitcoin_anchor": null   // populated async if anchor_to_bitcoin: true; v0 returns null + later webhook (deferred v1)
}
```

Errors specific to `/v1/sign`:
- `401 auth_required`
- `403 workspace_not_owned` — token does not own/member of `workspace_id`
- `403 first_public_sign_requires_session` — `classification: PUBLIC` from API key on a workspace's first PUBLIC emission
- `409 idempotency_key_replayed_with_different_body`
- `422 payload_too_large` — `content` exceeds 1 MiB
- `429 quota_exceeded`

#### Behavioral guarantees
- Idempotent on `Idempotency-Key` (canonical; legacy `X-Seif-Idempotency-Key` accepted during v0.5 transition — see §2.5).
- Returns within 2s p95 even when `log.status == pending` (log write is async; sign itself is sync).
- `canonical_hash` is deterministic across implementations (defined in §8).

### 4.2 GET /v1/{user}/{workspace}/evidence/{evidence_id}

Fetch evidence JSON for verification or display.

#### Request
```http
GET /v1/{user}/{workspace}/evidence/{evidence_id}
Authorization: Bearer <token>     # required for non-PUBLIC; optional for PUBLIC
```

#### Response (200)
```json
{
  "evidence_id": "ev_<16hex>",
  "canonical_hash": "<sha256_hex>",
  "signature": "<ed25519_sig_hex>",
  "public_key": {
    "id": "pk_<short>",
    "algorithm": "ed25519",
    "key_pem": "-----BEGIN PUBLIC KEY-----\n...\n-----END PUBLIC KEY-----"
  },
  "artifact": {
    "kind": "diff",
    "content_type": "text/plain",
    "content_hash": "<sha256_hex>",
    "content_size_bytes": 482,
    "content": "<base64 if classification allows; omitted otherwise>"
  },
  "signed_at": "2026-05-15T12:34:56Z",
  "workspace": {"user_slug": "and2carvalho", "workspace_slug": "proj-x", "owner_id": "u_<uuid>"},
  "classification": "PUBLIC",
  "log": { /* same as §4.1 response */ },
  "bitcoin_anchor": null
}
```

#### Legacy redirect

The flat (pre-namespacing) endpoint `GET /v1/evidence/{evidence_id}` accepts the request and:
- If the auth context maps to the evidence's workspace: returns the JSON directly (compatibility).
- Otherwise: returns `307 Temporary Redirect` to the canonical namespaced URL with appropriate auth context expected.

### 4.3 Verify HTML

Browser-facing verify page at `https://seifprotocol.com/{user}/{workspace}/v/{evidence_id}` renders:

- Header: owner banner ("Owned by /{user}/{workspace}").
- Verification result: ✓ Signature valid (Ed25519 by `pk_<short>`) · ✗ Mismatch (canonical hash diverges).
- Log inclusion: ✓ Logged in transparency tree at index 47291 (with copy-to-clipboard for full proof) · ⏳ Pending · — Skipped (classification + tier permitted).
- Bitcoin anchor: ✓ Anchored in block 8XX,XXX at <timestamp> · — Not anchored.
- Artifact preview: rendered if classification allows + content type supports inline rendering (text, diff, JSON).
- Metadata: signed-at timestamp, classification badge, link to canonical API URL.

The verify HTML is delivered by the suite (`seifprotocol.com`) but pulls data from `api.seifprotocol.com/v1/{user}/{workspace}/evidence/{id}`. Server-side rendering for social-card preview (OpenGraph) returns synthesized image at `/{user}/{workspace}/v/{evidence_id}/og.png`.

### 4.4 POST /v1/workspaces/{id}/keys — workspace signing-key registry (D7)

Register a workspace's Ed25519 **public** key. Append-only + rotatable; the private key is **never transmitted**. Owner/workspace-bound to `{id}`. This materializes **INV-CANONICAL-WRITER** — the `canonical_writer.fingerprint` declared in the workspace config (§7.4) becomes the trust anchor instead of being inert. Single-sourced from the engine landing (`seif-engine` PR #155: `provenance/signing_keys.py`, migration `018_engine_workspace_signing_keys.sql`).

Request: `POST /v1/workspaces/{id}/keys` + `{"public_key": "<base64 of the raw 32-byte Ed25519 public key>"}`.

Response (201):
```json
{
  "workspace_id": "ws_<id>",
  "key_fingerprint": "pk_<8hex>",              // sha256(raw pubkey)[:8] == canonical_writer.fingerprint
  "public_key": "<base64>",
  "algorithm": "ed25519",
  "active": true,
  "rotated": false,                            // true when this supersedes a prior active key
  "canonical_writer_fingerprint": "pk_<8hex>",
  "reconciled": true,                          // true when canonical_writer.fingerprint was populated/updated
  "created_at": "<rfc3339>"
}
```

- **Append-only, one active key per workspace.** A new fingerprint appends a row and deactivates the prior active key (rotation); history retained. Re-registering the same fingerprint is idempotent.
- **Reconciles `canonical_writer.fingerprint`** in `engine.workspaces.config.canonical_writer` (§7.4) — one concept, not a parallel one.
- The engine stores only the **public** key; it never holds or requests the private key.
- Errors (envelope §2.4): `auth_required`/`auth_invalid` (401); `workspace_not_found` (404, anti-enum); `invalid_public_key` (422, not base64 of a 32-byte Ed25519 key); `storage_unavailable` (503).

### 4.5 POST /v1/evidence — ingest a locally-signed Frame (D7)

Ingest a **pre-signed** evidence Frame. The engine verifies the embedded signature against the workspace's **registered** key (§4.4) — **NOT** the engine key — and persists it with `signer = "workspace"`. The engine **never re-signs** an ingested artifact; an unregistered or invalid frame is rejected, never silently server-signed (that would violate D7's "the key never leaves the machine"). Single-sourced from `seif-engine` PR #155 (`evidence_store.ingest_signed_frame`).

Request body = the **CLI Frame** (nested, `frame.go`): `{evidence:{kind, content_type, content, content_encoding, classification, workspace_id, metadata}, evidence_id, canonical_hash, signature_public_key (base64, must be a registered key), signature (Ed25519 **hex**), signed_at}`. A **G3 shape adapter** normalizes the nested CLI Frame into the engine's splayed store shape at ingest (one documented place; an already-splayed frame is accepted unchanged). `content` is never re-normalized (ANSI-strip is sign-time only) — mutating signed bytes would break the signature.

Response (201): `{evidence_id (re-derived from the verified canonical_hash), canonical_hash, signer:"workspace", public_key, signed_at, signed_url, verify_url_short, log_entry_id (null when seif-log unconfigured — soft-fail)}`.

- **Sovereignty (load-bearing):** the engine stores only the public key and never signs the artifact. After registration the frame verifies **GREEN** at `GET /v1/evidence/{id}` with `signer:"workspace"`.
- The verifier accepts **either** the engine key (server-signed, §4.1) **or** a registered workspace key (locally-signed); it records which signer verified. Engine-signed frames are unaffected (no regression).
- An **engine-signed** frame is **refused** on this route (`signature_unverifiable`) — engine-signed evidence belongs to `POST /v1/sign`, keeping the two paths distinct so the engine never becomes the trust root for `/v1/evidence`.
- Transparency-log append is **soft-fail** (mirrors §4.1).
- Errors (envelope §2.4): `auth_required`/`auth_invalid` (401); `workspace_not_found` (404, anti-enum); `key_not_registered` (409, the frame's pubkey is not registered); `frame_invalid` (422, missing/malformed); `signature_unverifiable` (422, sig fails or key is the engine key); `key_fingerprint_mismatch` (422, frame `workspace_id` ≠ request workspace).

> **Note — signature encoding:** §4.1/§4.2/§4.4/§4.5 use **hex** for the Ed25519 *evidence* signature, matching the implemented engine store + CLI `frame.go` (`evidence_store.sign_evidence`). The earlier `<ed25519_sig_b64>` notation in §4.1/§4.2 was doc drift vs the hex impl — **reconciled to hex in v0.13** (s689 cross-consumer impact pass: `docs/reference/signature-encoding-hex-vs-b64-reconciliation.md`). §5.1's `signed_tree_head.signature` is a **different** signature (the **log's** key over the Merkle tree head, `seif-log` `log_signing.sign_sth`) and is **base64 by design** — not drift; do **not** flip it.

---

## 5. Transparency log (D9-C, cache-backed CT)

Per `decision-2026-05-15-product-architecture-final.seif` D9=C: cache-backed CT-style inclusion proof rendered inline in verify HTML. Phase A delivers the cache-backed shape; Phase C delivers the full external CT-monitor sync surface.

### 5.1 GET /v1/log/proof/{entry_id}

Returns the inclusion proof for a log entry:

```json
{
  "entry_id": "log_<uuid>",
  "leaf_hash": "<sha256_hex>",
  "tree_size": 47291,
  "tree_head_hash": "<sha256_hex>",
  "audit_path": ["<sha256_hex>", "<sha256_hex>", ...],   // sibling hashes from leaf to root
  "signed_tree_head": {
    "tree_size": 47291,
    "tree_head_hash": "<sha256_hex>",
    "timestamp": "2026-05-15T12:35:00Z",
    "signature": "<ed25519_sig_b64>"
  }
}
```

Verifiers reconstruct the root using `leaf_hash` + `audit_path` and confirm it equals `tree_head_hash`, then verify `signed_tree_head.signature` against the log's published Ed25519 public key.

### 5.2 Log entry retrieval (`GET /v1/log`)

Paginated read of log entries. Two surfaces:

- `GET /v1/log` — flat-global feed; PUBLIC entries only (no auth required for read).
- `GET /v1/{user}/{workspace}/log` — workspace-filtered feed (per amendment-002 namespacing); auth required; returns entries owned by the named workspace at any classification visible to the caller.

#### Request
```http
GET /v1/log?limit=<int>&after_id=<uuid>
GET /v1/{user}/{workspace}/log?limit=<int>&after_id=<uuid>
Authorization: Bearer <token>     # required for the workspace-scoped surface; optional for the global surface
```

Query parameters:

| Name | Type | Default | Notes |
|---|---|---|---|
| `limit` | int | 20 | Max 100. Server clamps higher values. |
| `after_id` | UUID | omitted | Cursor: return entries strictly after the given `entry_id`. Omit to start from the head. |

#### Response (200)
```json
{
  "entries": [
    {
      "entry_id": "log_<uuid>",
      "evidence_id": "ev_<16hex>",
      "signed_at": "2026-05-15T12:34:56Z",
      "signer_slug": "and2carvalho/proj-x",
      "classification": "PUBLIC"
    }
  ],
  "next_cursor": "<entry_id-uuid-or-null>"
}
```

`next_cursor` is the `entry_id` of the last item in `entries` when more entries remain, or `null` when the caller has reached the tail. Clients pass `next_cursor` back as `after_id` on the next request. Ordering is server-defined but stable (typically descending `signed_at`, ties broken by `entry_id`).

#### Other log surfaces (Phase A week 2)

- `GET /v1/log/sth` — current signed tree head.
- `GET /v1/log/consistency?from=<size1>&to=<size2>` — consistency proof between two tree sizes.
- Time-window search (`start`+`end` query parameters) is a separate "log search" facet, deferred to a follow-up section in Phase A week 2.

Phase A v0 includes `/v1/log/proof/{entry_id}` (§5.1) and `/v1/log` (this section) fully specified. Remaining log endpoints land in Phase A week 2 alongside contract tests.

### 5.3 Flat-global vs filtered

- `seifprotocol.com/log` (flat-global) — CT-monitor-compatible Merkle log; no auth required to read SignedTreeHead + consistency + inclusion proofs.
- `seifprotocol.com/{user}/{workspace}/log` (filtered) — owner-scoped UI; auth required. Resolves to the same Merkle root but filters entries by `owner_id`.

---

## 6. Quota and rate limits (D7 enforce-from-day-1)

Per s102 cycle-open D7 answer: enforce from Phase A day 1.

### 6.1 GET /v1/quota

Returns the authenticated principal's current usage and tier:

```json
{
  "user_id": "u_<uuid>",
  "tier": "free",
  "windows": [
    {"resource": "sign", "window": "day", "limit": 100, "used": 17, "reset_at": "2026-05-16T00:00:00Z"},
    {"resource": "sign", "window": "month", "limit": 1000, "used": 124, "reset_at": "2026-06-01T00:00:00Z"},
    {"resource": "log_read", "window": "minute", "limit": 600, "used": 23, "reset_at": "2026-05-15T12:36:00Z"}
  ],
  "upgrade_url": "https://seifprotocol.com/account/billing"
}
```

### 6.2 Tier enforcement

| Tier | Sign/day | Sign/month | Workspaces | Notes |
|---|---|---|---|---|
| `free` | 100 | 1000 | 3 | Default for new accounts |
| `pro` | 5000 | 100000 | 25 | Phase C activates billing scaffold |
| `enterprise` | unlimited | unlimited | unlimited | Custom contract; not self-serve |

Phase A ships free + pro tiers active in code but **no payment processor** — pro upgrades require manual operator action (matches the "billing scaffold accepting test payloads" exit criterion). Phase C wires the payment processor.

### 6.3 Billing scaffold endpoint (test-payload only in Phase A)

```http
POST /v1/billing/test-event
Authorization: Bearer <token>
Content-Type: application/json

{ "kind": "subscribe", "tier": "pro", "test_token": "tt_<uuid>" }
```

Returns 202 with a `processed_at` timestamp. No payment processor wired. Endpoint exists to validate that the engine can ingest billing events; production processor (Stripe? LemonSqueezy? deferred decision) plugs in at Phase C.

---

## 7. Workspace endpoints (amendment-002 namespacing)

### 7.1 POST /v1/workspaces

Create a workspace under the authenticated user.

```http
POST /v1/workspaces
Authorization: Bearer <token>
Content-Type: application/json

{
  "workspace_slug": "proj-x",
  "display_name": "Project X",
  "visibility": "public" | "private"   // affects default classification of signs in this workspace
}
```

Response (201):
```json
{
  "workspace_id": "ws_<uuid>",
  "user_slug": "and2carvalho",
  "workspace_slug": "proj-x",
  "display_name": "Project X",
  "visibility": "private",
  "owner_id": "u_<uuid>",
  "created_at": "2026-05-15T12:00:00Z",
  "urls": {
    "home": "https://seifprotocol.com/and2carvalho/proj-x",
    "api": "https://api.seifprotocol.com/v1/and2carvalho/proj-x"
  }
}
```

Slug uniqueness is scoped per-user (`acme/proj-x` and `bob/proj-x` coexist). Reserved global slugs (see §3.1) cannot be used as workspace slugs.

### 7.2 GET /v1/workspaces

List the workspaces the authenticated principal owns or is a member of. Used by `seif workspace` (list view) and the engine self-test.

#### Request
```http
GET /v1/workspaces
Authorization: Bearer <token>
```

#### Response (200)
```json
{
  "workspaces": [
    {
      "user_slug": "and2carvalho",
      "workspace_slug": "proj-x",
      "role": "owner"
    }
  ]
}
```

Notes:

- `role` is one of `owner` | `member`; Phase A solo-dev tier yields only `owner` (multi-member workspaces land in D7 v2).
- The response carries the slug pair (`user_slug` + `workspace_slug`) — clients reconstruct the canonical URL via §2.1. Full workspace metadata (display name, visibility, IDs, timestamps) is fetched per-workspace via §7.3.
- Empty membership returns `{"workspaces": []}` (200, not 404).

#### Errors
- `401 auth_required` — no token.
- `401 token_expired` / `401 token_revoked`.

### 7.3 GET /v1/{user}/{workspace}

Returns workspace metadata (auth optional for `visibility: public`).

### 7.4 GET / PATCH /v1/workspaces/{id}/config — control plane (D6)

The workspace **control plane** write path. Ratified by `DESIGN-MEMO-2026-06-01-control-plane-convergence-seif-desktop` §5 D6 — the keystone that lights up the desktop + web settings surfaces. Supersedes the Phase-0 Z-6 blind-merge PATCH stub (which bound no principal to the workspace and merged JSONB without an allow-list, topology, or audit — a cross-workspace write hole).

**Auth (both verbs):** bearer **bound to `{id}`** — owner-grade (workspace-bound key, master key, or a session owning `{id}`). A principal authenticated for a *different* workspace receives `404 workspace_not_found` (anti-enumeration; never `403`, which would confirm existence).

#### 7.4.1 GET /v1/workspaces/{id}/config

Returns the effective config (defaults ⊕ marker base ⊕ DB-ratified overrides), the read-only field list, and the recent change trail.

Response (200):
```json
{
  "workspace_id": "ws_<uuid>",
  "config": {
    "workspace_type": "umbrella" | "standalone" | "container" | null,
    "store_profile": "full" | "compose-image" | null,
    "visibility": "private" | "public",
    "share_allowlist": ["<ref>", "..."],
    "classification_ceiling": "PUBLIC" | "INTERNAL" | "CONFIDENTIAL",
    "name": "<str>" | null,
    "canonical_writer": {"host_label": "<str>", "readers": ["..."], "fingerprint": "<str>"} | null
  },
  "read_only": ["classification", "created_at", "fingerprint", "members", "owner_id", "workspace_id"],
  "recent_changes": [
    {"at": "<iso8601>", "principal": "<id>", "changed": {"<field>": {"from": <old>, "to": <new>}}}
  ]
}
```

- `visibility` default `private` (D5: GitHub-style private-by-default, opt-in public per workspace).
- `classification_ceiling` default `INTERNAL`; ordering `PUBLIC < INTERNAL < CONFIDENTIAL`.
- Read-only-by-design fields appear in `config` (where applicable) **and** are named in `read_only` — they are never silently omitted, and a PATCH attempting them is rejected (see §7.4.3), never silently dropped.

#### 7.4.2 PATCH /v1/workspaces/{id}/config

Partial JSON over the mutable allow-list. Idempotent. Pipeline: **bind → validate → merge → topology → audit → persist → return new state**. Returns the new effective state (`{workspace_id, config, recent_changes}`), same shape as §7.4.1.

| Class | Fields |
|---|---|
| **Mutable** (PATCH-able) | `workspace_type`, `store_profile`, `visibility`, `share_allowlist`, `classification_ceiling`, `name`, `canonical_writer` |
| **Read-only** (rejected, never dropped) | `workspace_id`, `fingerprint`, `members`, `created_at`, `owner_id`, `classification` |

**Topology validation** (rejected with `topology_invalid`) — per `DESIGN-MEMO-2026-05-26-store-v2-workspace-taxonomy`:
- `workspace_type = umbrella` ⇒ `members > 0`
- `workspace_type = container` ⇒ `store_profile = compose-image`
- `store_profile = full` ⇒ `workspace_type ≠ container`
- `store_profile = compose-image` ⇒ `workspace_type = container`

**Audit:** every successful PATCH appends an entry (`{at, principal, changed:{field:{from,to}}}`) to an append-only trail, surfaced as `recent_changes` in GET (capped, most-recent-first). Config mutations are **not** transparency-logged — config ≠ signed content; the crypto CT log (§5) covers artifacts, not control-plane state.

#### 7.4.3 Errors (envelope per §2.4)

Workspace-config uses the **nested** error envelope `{error:{code, message, request_id}}` shared with §3 (authentication) and the read-API surface — **not** the flat `{ok:false,…}` paid-verb envelope of §11.4.3. Codes:

| HTTP | code | when |
|---|---|---|
| 401 | `auth_required` | no bearer |
| 401 | `auth_invalid` | bearer rejected |
| 404 | `workspace_not_found` | unknown `{id}` **or** cross-workspace principal (anti-enum) |
| 400 | `bad_json` | unparseable body |
| 422 | `field_read_only` | PATCH names a read-only field |
| 422 | `unknown_field` | PATCH names a field outside the allow-list |
| 422 | `invalid_value` | value fails enum/type validation |
| 422 | `topology_invalid` | resulting state violates a taxonomy rule above |
| 503 | `storage_unavailable` | backing store not configured |

### 7.5 DELETE /v1/workspaces/{id} — lifecycle (soft-delete + cascade detach)

Workspace lifecycle completion (convergence memo §4). **Soft-delete** — reversible by design, not a hard purge — plus **cascade detach** from every pod's composition. Single-sourced from the engine landing (`seif-engine`: `serve_v2.py` `do_DELETE` + `workspace_registry.py` + migration `017_engine_workspace_soft_delete.sql`).

**Auth:** bearer **bound to ownership** (owner-grade / session owning `{id}`). Cross-owner / unknown → `404 workspace_not_found` (anti-enumeration; never 403).

**Semantics:**
- **Soft-delete:** stamps `deleted_at`/`deleted_by` on the workspace row. The row stays — existing `ON DELETE CASCADE`/`SET NULL` foreign keys (billing, sync_operations, watermark envelopes, …) **do not fire**.
- **Cascade detach:** removes the workspace from every pod's membership (`engine.pod_workspaces`, §7.6) in the **same transaction**, audited (reuses the `pod_membership_audit` trail).
- **Idempotent:** deleting an already-soft-deleted workspace is a no-op `200` (not a second tombstone, not 404).
- **Read-path exclusion:** a soft-deleted workspace disappears from `GET /v1/workspaces` (list) and returns `404 workspace_not_found` from `/config`, `/summary`, and the other per-workspace read surfaces. It is structurally invisible to its owner once deleted.

Response (200):
```json
{
  "workspace_id": "ws_<id>",
  "deleted_at": "<iso8601>",
  "detached_from_pods": ["<pod_id>", "..."]
}
```

#### 7.5.1 Errors (envelope per §2.4)

Nested `{error:{code, message, request_id}}` (the §3/§7.4 surface):

| HTTP | code | when |
|---|---|---|
| 401 | `auth_required` / `auth_invalid` | no / rejected bearer |
| 404 | `workspace_not_found` | unknown `{id}` **or** cross-owner principal (anti-enum) |
| 503 | `storage_unavailable` | backing store not configured |

**Out of scope (follow-ups):** restore / un-delete; hard purge / GC of tombstoned workspaces (a retention sweep).

### 7.6 Pod composition — membership CRUD (D2)

The pod **composition plane**. Ratified by `DESIGN-MEMO-2026-06-01-control-plane-convergence-seif-desktop` §5 **D2** (anti-syncopathy *clarified*, not reversed): these routes mutate the pod **membership manifest** (refs only); `/v1/sync` remains the **sole** orchestrator of materialization. There is no dedicated compose/materialization endpoint — composition gets a managed front door, sync stays the one orchestrator. Single-sourced from the engine landing (`seif-engine`: `serve_v2.py` pod routes + `pod_membership.py` + migration `016_engine_pod_workspaces.sql`).

**Auth (all three verbs):** bearer **bound to pod ownership** (owner-grade / session owning the pod). A principal that does not own `{id}` receives `404 pod_not_found` (anti-enumeration; never `403`).

#### 7.6.1 GET /v1/pods/{id}

Returns pod metadata, the materialized image refs, **and** the composition manifest.

Response (200):
```json
{
  "pod_id": "<id>",
  "namespace": "<user-slug>/<pod-slug>",
  "display_name": "<str>",
  "images": [ {"workspace_id": "ws_<id>", "nucleus_root": "<64hex>", "updated_at": "<iso8601>"} ],
  "members": [
    {"workspace_id": "ws_<id>", "name": "<str>", "role": "<str>",
     "nucleus_root": "<64hex>|null", "added_at": "<iso8601>", "added_by": "<principal>"}
  ],
  "recent_changes": [ {"at": "<iso8601>", "principal": "<id>", "changed": {"<field>": {"from": <old>, "to": <new>}}} ]
}
```

- `images[]` are the materialized HEAD refs (from `pod_nucleus_refs`), **untouched** by membership CRUD.
- `members[]` is the declared composition. `nucleus_root` per member is **derived** from the member workspace's HEAD (join) and is **read-only-by-design** (rejected on POST, never silently dropped); `added_at`/`added_by` are server-stamped and read-only.

#### 7.6.2 POST /v1/pods/{id}/workspaces

Add a workspace ref to the composition manifest. **Manifest-CRUD only — does NOT materialize.**

Body: `{workspace_id, name?, role?}`. The caller must own both the pod and the workspace. Validates → audits → returns the updated manifest.

Response (201):
```json
{ "pod_id": "<id>", "members": [ ... ], "recent_changes": [ ... ] }
```

#### 7.6.3 DELETE /v1/pods/{id}/workspaces/{workspace_id}

Detach a member ref. **Idempotent** — removing a non-member is a no-op `200` (not `404`), mirroring §7.4 PATCH idempotency. Detach only; the workspace itself is untouched. Audits only a real removal. Returns the updated manifest (same shape as §7.6.2, `200`).

#### 7.6.4 Audit + anti-syncopathy

Every membership mutation appends to an append-only trail (a dedicated `pod_membership_audit` table — pods carry no config JSONB and a DELETE removes the member row, so an embedded trail would not survive), surfaced as `recent_changes`. **None of these routes call `/v1/sync`, finalize, or materialize** — they mutate refs; the user runs `seif sync` / `seif compose push` to materialize, exactly as before.

#### 7.6.5 Errors (envelope per §2.4)

Uses the **nested** `{error:{code, message, request_id}}` envelope shared with §3/§7.4 — **not** the flat §11.4.3 paid-verb envelope. Codes:

| HTTP | code | when |
|---|---|---|
| 401 | `auth_required` / `auth_invalid` | no / rejected bearer |
| 404 | `pod_not_found` | unknown `{id}` **or** cross-owner principal (anti-enum) |
| 404 | `workspace_not_found` | `workspace_id` unknown or not owned |
| 409 | `workspace_already_in_pod` | POST of an existing member |
| 422 | `field_read_only` | body names a read-only member field (`nucleus_root`/`added_at`/`added_by`) |
| 422 | `unknown_field` | body names a field outside `{workspace_id, name, role}` |
| 422 | `invalid_request` | malformed body / missing `workspace_id` |
| 503 | `storage_unavailable` | backing store not configured |

### 7.7 GET /v1/workspaces/{id}/coherence — free coherence verdict (D5)

The **free, unsigned** coherence verdict for a workspace — the "branch-protection" read (convergence memo §6). It is the **same audit** as the paid signed report, **minus the signature**: the existing frozen view-type `SEIF-COHERENCE-REPORT-v1` (`docs/schemas/SEIF-COHERENCE-REPORT-v1.json`) is the single source of shape. Free vs paid differ by exactly one thing — the `engine_signature`.

**This reuses a frozen schema — it invents no fields.** (Earlier brief prose "G0–G5 / tesla_bobbin" was an orchestrator error conflating the *quality-gate* stance measurement with the *coherence-audit* artifact; the audit artifact below is the correct, frozen shape.)

**Auth:** owner-grade bound to `{id}`; cross-owner / unknown → `404 workspace_not_found` (anti-enum). For `visibility=public` workspaces (§7.4 config, D5) the verdict is served **without auth** (public projection). **Free — no tier gate** (the *signed* report is the paid moat).

Response (200):
```json
{
  "protocol": "SEIF-COHERENCE-REPORT-v1",
  "scope": "workspace",
  "workspace_id": "ws_<id>",
  "as_of": "<rfc3339>",
  "engine_version": "<str>",
  "ceiling": "PUBLIC|INTERNAL|CONFIDENTIAL",
  "audit_result": {
    "ok": true,
    "memos_total": 0,
    "memos_grounded": 0,
    "missing_invariants": [],
    "dangling_dependencies": [],
    "duplicate_open_locks": [],
    "violations": [ {"memo": "<name>", "severity": "HIGH|MEDIUM|REVIEW|LOW", "rule": "<id>", "evidence": "<str>"} ],
    "counts": {"HIGH": 0, "MEDIUM": 0, "REVIEW": 0, "LOW": 0}
  },
  "signed": false
}
```

- **`signed: false`** marks the free verdict as an *unverified snapshot*. The **paid** signed report (`POST /v1/audit-coherence`) returns the identical `audit_result` **plus** `engine_signature` (`{alg, key_fingerprint, signature, signed_at}`) + transparency-log entry → the verifiable compliance artifact. This section does **not** touch that paid path.
- **Empty state:** no audit run yet → `200` with `audit_result.ok=true, memos_total=0` (an empty verdict), **not** an error.
- The engine **stores and serves** the verdict produced by the audit machinery; it does not recompute coherence on read.

#### 7.7.1 Errors (envelope per §2.4)

Nested `{error:{code,message,request_id}}`: `workspace_not_found` (404, doubles as cross-owner anti-enum), `auth_required`/`auth_invalid` (401 — private only), `storage_unavailable` (503).

#### 7.7.2 POST /v1/workspaces/{id}/coherence — free verdict producer

The **free, unsigned** producer that backs §7.7's GET. Runs the audit machinery (`build_report_body()` — the **same** machine as the paid `POST /v1/audit-coherence`, not a reimplementation), persists the result with `signed:false`, and returns it. Owner-bound to `{id}` (cross-owner → 404 anti-enum); **no tier gate** (free). Single-sourced from the engine landing (`seif-engine` PR #156: `audit/verdict_store.py`, migration `019_engine_coherence_verdicts.sql`).

- Response: the §7.7 GET shape (frozen `SEIF-COHERENCE-REPORT-v1` `audit_result` + `signed:false`).
- Distinct from the **paid** `POST /v1/audit-coherence` (the signed moat) by exactly the `engine_signature` — the free producer never signs.
- The store keeps a per-workspace **capped history** (`(workspace_id, as_of)`); the GET (§7.7) returns the **latest** verdict only. A history/trend read is a separate future endpoint (the frozen single-report view-type carries no `recent[]` — deliberately not exposed).
- Errors: same set as §7.7.1.

### 7.8 Quality surfaces — three distinct artifacts (disambiguation)

SEIF measures quality at **three different granularities**. They are **not interchangeable** — an artifact at one granularity must not be served at another's endpoint. (This note exists because a brief once conflated them; the facts below are verified against the engine.)

| Artifact | Granularity | Shape (source) | Endpoint |
|---|---|---|---|
| **Quality-gate / triple-gate** | per-**text** | `triple_gate` with `tesla_bobbin_3/6/9` = stance/resonance/composite H(s) scores (`gate/quality_gate.py:assess`) | `POST /v1/quality-gate` — a text assessment, **not** a per-workspace read |
| **Coherence audit** | per-**workspace** | `SEIF-COHERENCE-REPORT-v1` `audit_result{ok, counts{HIGH/MEDIUM/REVIEW/LOW}, violations[], memos_grounded/total}` | free read **§7.7** (unsigned) · paid signed `POST /v1/audit-coherence` |
| **Object-model gates G0–G5** | per-**sync / HEAD** | `gate_verdict.verdicts[] = {gate, mode, status, reason, fix_hint}`, computed **engine-side at sync-finalize** (`serve_v2.py` finalize path) | the memo §6 "branch-protection panel" — served by **§7.8.1** `GET /v1/workspaces/{id}/gate-verdict` (the engine persists the finalize verdict + serves it free, store-and-serve, **not** recomputed). NOT §7.7. |

**Rule:** the per-workspace coherence read (§7.7) is the **coherence audit** (`audit_result`). The **G0–G5 branch-protection panel** is a separate surface keyed to the workspace's current HEAD; it is not the coherence audit and not the per-text quality-gate. Brief and implement each against the artifact that matches its granularity — and against *this contract's frozen shapes*, not prose.

> **⚠️ Product boundary — the per-text quality-gate is research-only, NOT in the product.** The `triple_gate` / `tesla_bobbin_3/6/9` cadence qualifier lives **only** in the Python dev-tool/engine. It has a **known cultural bias**: the resonance spiral has Latin-origin foundations and fails on other languages (Japanese is a glaring example), so it is **not product-ready** as a text qualifier. It is deliberately **excluded from the Go thin-CLI product** (`seif-cli`'s gate is stance(6/9)+hedging(3/9) only — *native divergence*, no triple_gate) and is **parked for future research** (to perfect or redirect post-revenue). The honest H(s) mathematics it builds on (halving `f_peak/f_n=0.5`, `ζ²=3/8`, the stance/resonance partition) **is** sound and ships in the Go product (`damping`); only the biased text-cadence *application* is withheld. **Never wire `triple_gate`/`tesla_bobbin` into a product surface.**

#### 7.8.1 GET /v1/workspaces/{id}/gate-verdict — free per-sync G0–G5 verdict

The **free** read of the per-sync / current-HEAD object-model **G0–G5** `gate_verdict` — the engine leg of the memo §6 "branch-protection panel". The engine **already computes** this verdict at every sync finalize (`sync_ops._gate_verdict_payload`, the §11.1.4 envelope) and previously **dropped** it; this endpoint serves the **persisted** payload. **Store-and-serve only — the engine does NOT recompute the gates on read.**

Distinct from §7.7 (per-workspace coherence audit) per the §7.8 table: this is the per-**sync/HEAD** reliability gate that actually accepts or blocks a push. Separate table, separate endpoint — never conflate.

**Auth:** owner-grade bound to `{id}`; cross-owner / unknown → `404 workspace_not_found` (anti-enum). For `visibility=public` workspaces (§7.4 config, D5) served **without auth** (public projection). **Free — no tier gate** (the signed coherence report stays the paid moat).

**Request:** `GET /v1/workspaces/{id}/gate-verdict` → the latest verdict for the workspace's current HEAD. Optional `?operation_id=syncop_<hex>` → the verdict for that specific finalized sync (workspace-scoped; an op from another workspace reads as empty).

Response (200):
```json
{
  "workspace_id": "ws_<id>",
  "nucleus_root": "<hex|null>",
  "manifest_sha256": "<sha256|null>",
  "as_of": "<rfc3339>",
  "passed": true,
  "blocked_by": [],
  "verdicts": [ {"gate": "<id>", "mode": "server", "status": "pass|fail|BLOCK", "reason": "<str>", "fix_hint": "<str>"} ],
  "mode": "server",
  "tooling_available": true
}
```

- The payload is the §11.1.4 `gate_verdict` (`passed`, `blocked_by`, `verdicts[]`, `mode`, `tooling_available`) returned **verbatim**, pinned to the `nucleus_root` / `manifest_sha256` it gated. `nucleus_root` is `null` on a fail-open pass-through (the engine accepted the push without an authoritative rebuilt root).
- **Empty state:** no sync finalized yet (genesis) → `200` with `{passed: null, verdicts: [], blocked_by: []}` (an empty verdict), **not** an error.
- The engine **persists** the verdict at finalize (same transaction, soft-fail — a persist failure never blocks a valid sync) and **serves** it here; it does not re-run the gate pipeline on read.
- Only the **gate verdict** is exposed, free; the *signed* coherence report (`POST /v1/audit-coherence`) remains the paid moat — this endpoint never signs.
- The store keeps per-sync history keyed by `operation_id`; the GET returns the **latest** for the current HEAD, or a specific sync via `?operation_id=`.

##### 7.8.1.1 Errors (envelope per §2.4)

Nested `{error:{code,message,request_id}}`: `workspace_not_found` (404, doubles as cross-owner anti-enum), `auth_invalid` (401 — private only), `storage_unavailable` (503).

Single-sourced from the engine landing (`seif-engine` PR #157: `sync/gate_verdict_store.py`, write-path in `sync_ops.finalize_operation`, migration `020_engine_sync_gate_verdicts.sql`).

---

### 7.9 SEIF-LINK federation — grant + discovery (E5 / phase A)

The engine leg of **inter-workspace federation** (`DESIGN-MEMO-2026-06-01-seif-link-federation`, RATIFIED; `orchestration.json` shapes frozen in `SEIF-ORCHESTRATION-v1` v0.16). An **exporter** declares a named surface (`exports[]`); its owner **grants** another workspace `owner_ratified` consent; the grantee **discovers** what it may import. **Phase A is consent + discovery only — it does NOT materialize** (anti-syncopathy: `/v1/sync` remains the sole materialization orchestrator, exactly as §7.6; the scoped import-pull is **phase B**). All four routes are **free** (no tier gate) and use the nested `{error:{code,message,request_id}}` envelope (§2.4 / §7.6).

**Auth:** owner-grade bound to `{id}` (the route's subject workspace) — mirrors §7.4/§7.6. A principal not owning `{id}` → `404 workspace_not_found` (anti-enum, never `403`). The **grantee is, by design, a different owner's workspace** — it is NOT owner-checked (that is the cross-owner premise, D4).

#### 7.9.1 POST /v1/workspaces/{id}/exports/{name}/grants — issue an owner_ratified grant

The cross-owner authorization primitive (D4). `{id}`'s owner consents that `grantee_workspace_id` may import export `{name}` at `classification_ceiling`. Owner-bound to `{id}` (the **exporter**); manifest-CRUD only (does NOT materialize). Idempotent — re-granting refreshes the ceiling.

- Request body: `{ "grantee_workspace_id": "<ws>", "classification_ceiling": "PUBLIC|INTERNAL|CONFIDENTIAL" }`
- Response (201): `{ exporter_workspace_id, export_name, grantee_workspace_id, classification_ceiling, trust: "owner_ratified" }`
- Errors: `404 workspace_not_found` (cross-owner/unknown `{id}`, anti-enum) · `422 invalid_request`/`unknown_field` · `401 auth_invalid` · `503 storage_unavailable`.

#### 7.9.2 DELETE /v1/workspaces/{id}/exports/{name}/grants/{grantee} — revoke

Owner-bound to `{id}` (exporter). **Idempotent** — revoking a non-grant is a `200` no-op (mirrors §7.6 detach), not `404`.

- Response (200): `{ exporter_workspace_id, export_name, grantee_workspace_id, revoked: <bool> }`
- Errors: `404` (cross-owner/unknown `{id}`) · `401` · `400 invalid_request` (missing segments).

#### 7.9.3 GET /v1/workspaces/{id}/links — peers + per-peer granted exports

Owner-bound to `{id}`. Returns the exports `{id}` has been granted, grouped by granting peer — derived from the grant record (no `orchestration.json` read, no materialization).

- Response (200): `{ workspace_id, peers: [ { workspace_id: <exporter>, exports: [ { name, classification_ceiling, granted_at } ] } ] }`
- Empty (no grants) → `200` with `peers: []`. Errors: `404` (cross-owner/unknown) · `401`.

#### 7.9.4 GET /v1/workspaces/{peer_id}/exports — consent-gated discovery (A15 fail-closed)

Discover a peer's exports. **Consent-gated** — two views: the **exporter** viewing their own issued grants (owns `{peer_id}`), or a **grantee** discovering what it may import (holds an `owner_ratified` grant from `{peer_id}` on a workspace it owns). A caller with **no grant** from `{peer_id}` → `404` (anti-enum: the peer's existence/exports are never revealed to a non-consented principal). **Never public** (unlike §7.7) — always requires auth.

- Response (200): `{ workspace_id: <peer>, exports: [ { name, classification_ceiling, grantee_workspace_id, granted_at } ] }`
- Errors: `404 workspace_not_found` (no consent / unknown, anti-enum) · `401 auth_invalid`.

**Storage:** `engine.export_grants` (`seif-engine` migration 021) — `(exporter_workspace_id, export_name, grantee_workspace_id, classification_ceiling, trust, granted_by, granted_at)`, one grant per `(exporter, export, grantee)`. The grant captures the consented ceiling; **phase B's import-pull enforces `min(export.ceiling, grant.ceiling)` at resolution, fail-closed, and binds only to declared exports** (A15) — §7.9 is the consent + discovery layer phase B builds materialization on. Single-sourced from the engine landing (`seif-engine` PR #158: `federation/grant_store.py` + `grants.py`, 4 routes in `serve_v2.py`, migration `021_engine_export_grants.sql`).

### 7.10 SEIF-LINK federation — scoped import-pull (E5 / phase B)

The materialization leg of inter-workspace federation (`DESIGN-MEMO-2026-06-01-seif-link-federation` §4/§6, RATIFIED). Builds on the §7.9 consent layer: a grantee that holds an `owner_ratified` grant resolves a single binding and **pulls the exporter's scoped, ceiling-filtered, `mount_as`-remapped subtree read-only**. The endpoint **emits a manifest; it does NOT materialize** — the existing client pull (`GET /v1/sync/blob/{sha256}` over the shared CAS, §11.1) writes the blobs. `/v1/sync` stays the sole materialization orchestrator (anti-syncopathy, §7.6); this is a **read/scoping** surface, not a second materializer. Wire shapes: [`docs/schemas/SEIF-LINK-IMPORT-PULL-v1.json`](docs/schemas/SEIF-LINK-IMPORT-PULL-v1.json).

#### 7.10.1 POST /v1/workspaces/{id}/links/{peer}/import-pull — emit a scoped manifest

**Auth:** owner-bound to `{id}` (the **importer**) **AND** a grant row `({peer}, from, {id})` exists. A caller not owning `{id}`, or holding no grant from `{peer}`, → `404 workspace_not_found` (anti-enum — never reveal that `{peer}` or the export exists to a non-consented principal). Cross-owner is the premise: `{peer}` is a different owner; consent is the §7.9 grant, not owner-binding on `{peer}`.

- Request body: `{ "from": "<export_name>", "mount_as": "<local read-only prefix>" }` (`mount_as` required for `sovereign_path` exports).
- **Resolution — engine-side, every leg fail-closed (A15, memo §4):**
  1. Read `{peer}`'s `orchestration.json` from its HEAD nucleus. **Unparseable / missing / malformed → `404`** (never resolve against an undeterminable declaration; never "open by default").
  2. Find `exports[]` where `name == from`. **Undeclared / unknown name → `404`** (the import names only what the export published; `paths` outside the declared globs are not in the resolved manifest, period).
  3. `effective_ceiling = min(export.classification_ceiling, grant.classification_ceiling)`.
  4. Resolve manifest entries under the export's declared `paths`; **exclude** any entry whose `classification` is above `effective_ceiling`. **An entry whose classification cannot be determined (e.g. corrupt or absent classification envelope) is treated as ABOVE the ceiling and excluded** — never included by default. This reuses the existing per-entry classification gate (§7.7 / §11.1 read path); federation never downgrades a blob, the ceiling only refuses to cross above the declared maximum.
  5. Remap each surviving entry's `path`: strip the export-declared prefix, prepend `mount_as`; preserve the original as `source_path` (read-only audit provenance) and tag `provenance: "imported"`.
- **Response (200, clean):** a `ScopedManifest` — `{ conflict: false, source_workspace_id, export_name, mount_as, effective_ceiling, nucleus_root, manifest_sha256, manifest: { entries: [ { path, source_path, sha256, size?, classification, provenance: "imported" } ] } }`. The client feeds `entries[]` through its existing pull blob-download chain, writing each **read-only** under `mount_as` (a quarantined namespace, e.g. `memory/imported/<peer>/…`, never interleaved with the importer's authored tree).
- **Response (200, conflict — re-pull, A26 / memo §6):** an `ImportPullConflict` — `{ conflict: true, source_workspace_id, export_name, mount_as, upstream_root, local_imported_root, diverged_paths: [...], resolution: "owner_manual" }`. Returned when `{peer}`'s upstream HEAD changed **AND** the local copy under `mount_as` was modified since the last import. The engine **refuses the update and reports** — never auto-merge, never last-writer-wins; the importer resolves manually.
- Errors: `404 workspace_not_found` (no grant / undeclared export / unparseable peer declaration / unknown `{id}` — all anti-enum) · `422 invalid_request` (missing `from`, invalid `mount_as`) · `401 auth_invalid` · `503 storage_unavailable`.

**INV-CANONICAL-WRITER (memo §6):** imported content is a read-only projection of `{peer}`'s canonical writer — never re-signed by `{id}`, never folded into `{id}`'s nucleus as original authorship, never pushed back, and **not** counted toward `{id}`'s G0–G5 gate authorship (preserving INV-THIN-CLIENT). The mount is a *view*, not a *merge*.

**Re-pull conflict signal.** To let the engine detect divergence (the conflict response above), the client passes its last-imported nucleus root as a **`local_imported_root` query parameter** on the import-pull request (the frozen request body stays `{from, mount_as}`, `additionalProperties:false`). Absent (first import) → no conflict possible; the engine emits the clean `ScopedManifest`.

**Build note (D3, agent-A flag):** the exact file:line of the per-entry classification gate to reuse (step 4) is the engine build's first locating task — reuse it, do not write a new classifier. Whether `mount_as` read-only is **enforced** (perms/quarantine) or **conventional** must be pinned by the build; if mechanical, the conflict report is defense-in-depth.

#### 7.10.2 GET /v1/workspaces/{id}/links/{peer}/blob/{sha256} — grant-gated federated blob read (E5 / phase B.2)

The materialization companion to §7.10.1. §7.10.1 emits a **scoped manifest**; this endpoint serves the **blobs** the grantee is entitled to — **grant-gated and scoped to the entitled manifest**, closing the boundary that the workspace-scoped `GET /v1/sync/blob` (§11.1) does **not** enforce for federation. **The federated client (`seif link import-pull`) fetches blobs HERE, not from `/v1/sync/blob`.**

**Why a separate endpoint (A15, the seam):** `GET /v1/sync/blob/{sha}?workspace_id={peer}` gates only by "`sha` ∈ `{peer}`'s engine-ceiling-filtered HEAD" — it has **no knowledge of federation grants or the export's declared scope**. A grantee (or, under the current lenient session bind, any logged-in principal) could thus read `{peer}` blobs **outside** the granted export's `paths` or above the grant's ceiling. §7.10.1 enforces A15 at manifest emission; without this endpoint that enforcement is **bypassable at the blob layer**. This endpoint re-asserts A15 at the byte read.

- **Auth:** owner-bound to `{id}` (the **importer**) **AND** a grant row `({peer}, <export>, {id})` exists. Else → `404 workspace_not_found` (anti-enum).
- **Scoping (STRICT — not the §11.1 lenient bind):** `sha` is served **iff** it is a member of the **scoped manifest** `{id}` is entitled to from `{peer}` — i.e. `sha ∈` the union, over every export `{peer}` has granted `{id}`, of `resolve_scoped_export_manifest(peer, export, min(export.ceiling, grant.ceiling))` (declared `paths` ∩ effective ceiling, the same §7.10.1 resolution). A `sha` that is in `{peer}`'s HEAD but **outside** any granted, declared, in-ceiling export → `404 blob_not_found` (anti-enum: never reveal an out-of-scope blob exists).
- **Response (200):** raw blob bytes (`application/octet-stream`, `X-Content-Type-Options: nosniff`), identical wire shape to §11.1's blob read.
- Errors: `404 workspace_not_found` (no grant / unknown `{id}`) · `404 blob_not_found` (sha out of the entitled scope, anti-enum) · `422 invalid_sha` · `401 auth_invalid` · `503 storage_unavailable`.

**Net:** a federated byte crosses the boundary **iff** (in a granted export) **and** (≤ min-ceiling) **and** (under the export's declared paths) — the same three-legged A15 fail-closed as §7.10.1, now enforced at the blob read, not just the manifest.

---

## 8. Schemas

### 8.1 Canonical hash (for `/v1/sign`)

```
canonical_hash = sha256(
  "SEIF-EVIDENCE-v1\n" +
  "kind=" + artifact.kind + "\n" +
  "content_type=" + artifact.content_type + "\n" +
  "content_sha256=" + sha256_hex(artifact.content) + "\n" +
  "classification=" + classification + "\n" +
  "workspace_id=" + workspace.workspace_id + "\n" +
  "metadata=" + jcs_canonicalize(artifact.metadata) + "\n"
)
```

- `jcs_canonicalize` is RFC 8785 JSON Canonicalization Scheme. Required: implementations MUST use JCS for `metadata` so two clients with the same data produce identical hashes.
- Encoding: `content` is hashed in its raw bytes (NOT base64-decoded again on server side if client sent base64).

### 8.2 Schema definition table

Authoritative JSON Schema files land at `docs/schemas/*.json` in Phase A week 2. The v0 markdown definitions above are normative until then.

### 8.3 Identifier formats

| Identifier | Format | Notes |
|---|---|---|
| `evidence_id` | `ev_<16hex>` | First 16 hex chars of `canonical_hash` |
| `log_entry_id` | `log_<uuid>` | UUIDv4 |
| `workspace_id` | `ws_<uuid>` | UUIDv4 |
| `user_id` | `u_<uuid>` | UUIDv4 |
| `key_id` (api key) | `key_<uuid>` | UUIDv4 |
| `public_key_id` | `pk_<8hex>` | First 8 hex chars of `sha256(public_key_pem)` |
| `secret` (api key) | `sk_live_<64base62>` | One-time reveal at create |

### 8.4 Database schema (owner column, amendment-002)

Per `decision-2026-05-15-product-architecture-final.seif` amendment-002.schema_implication_d7: from Phase A day 1, key tables carry:

```sql
-- evidence
CREATE TABLE evidence (
  evidence_id     TEXT PRIMARY KEY,         -- "ev_<16hex>"
  owner_type      TEXT NOT NULL,            -- "user" | "org" (org reserved for v2)
  owner_id        TEXT NOT NULL,            -- "u_<uuid>" or "org_<uuid>"
  workspace_id    TEXT NOT NULL,            -- "ws_<uuid>"
  canonical_hash  TEXT NOT NULL,
  signature       TEXT NOT NULL,
  public_key_id   TEXT NOT NULL,
  signed_at       TIMESTAMPTZ NOT NULL,
  classification  TEXT NOT NULL,
  content_blob_ref TEXT,                    -- pointer to object store
  metadata_jcs    JSONB,
  log_entry_id    TEXT,                     -- nullable until log writes
  bitcoin_anchor  JSONB,                    -- nullable
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE INDEX evidence_owner_workspace ON evidence(owner_id, workspace_id);

-- workspace
CREATE TABLE workspaces (
  workspace_id    TEXT PRIMARY KEY,         -- "ws_<uuid>"
  owner_type      TEXT NOT NULL,
  owner_id        TEXT NOT NULL,
  workspace_slug  TEXT NOT NULL,
  display_name    TEXT,
  visibility      TEXT NOT NULL,
  created_at      TIMESTAMPTZ NOT NULL DEFAULT now(),
  UNIQUE (owner_id, workspace_slug)
);
```

Phase A ships with `owner_type = 'user'` only; `'org'` is reserved (D7 v2 split).

---

## 9. Versioning and evolution

- **v0** — Phase A authoring. Wire shapes may change between commits. Consumers pin to commit SHA.
- **v0.x-rc.N** — Phase A week 4-6 release candidates. Frozen for one consumer release each; breaking changes require RC bump.
- **v1.0** — Phase A exit. Frozen wire shapes. Consumers move from SHA pins to tag pins (`v1.0.0`).
- **v1.x** — semver. Additive endpoints, additive optional fields, additive error codes → minor. Removal of an endpoint/field, change of semantics, new required field → major (`v2.0.0`).

### 9.1 Compatibility window

When a v2 ships, v1 endpoints remain available for **6 months** at the managed SaaS (`api.seifprotocol.com`). Self-hosted instances may run any version indefinitely; the contract test suite verifies both v1 and v2 against the same implementation when both are claimed.

### 9.2 Spec version negotiation

Servers advertise `X-Seif-Spec-Version` in every response. Clients can refuse to operate against an incompatible server (e.g., CLI v1 + server claiming `0.5.0` → CLI errors with "server too old"). Phase A ships with version header only (no negotiation handshake); a `GET /v1/meta/spec` endpoint lands in Phase A week 2 returning the full supported version list.

---

## 10. Open issues / TBD

Tracked as `tbd-NN-<slug>` and resolved before Phase A exit. New TBDs added by amendment to this file.

| ID | Issue | Owner | Resolution target |
|---|---|---|---|
| `tbd-01-short-url-render-vs-302` | Should `/v/{evidence_id}` render the verify HTML directly or always 302 to namespaced canonical? amendment-002 default: render direct + owner banner. Reconsider if SEO/social-card behavior differs. | engine impl | Phase A week 3 (after first OG render measurements) |
| `tbd-02-bitcoin-anchor-completion-channel` | When `anchor_to_bitcoin: true`, how is the completion communicated? Webhook? Long-poll endpoint? Async result on subsequent /sign? | engine impl | Phase A week 4 |
| `tbd-03-evidence-content-omission-for-classification` | For `CONFIDENTIAL` evidence, is `content` ever returned in `/v1/.../evidence/{id}`? Probably not by default; needs explicit operator-only endpoint? | spec author | Phase A week 2 |
| `tbd-04-org-slug-reservation` | Should org slugs (D7 v2) be reserved now in v0 to avoid collision when `org` owner_type ships? | spec author | Phase A week 2 |
| `tbd-05-payment-processor-decision` | Stripe vs LemonSqueezy vs Paddle for D7 billing wiring? Phase C decision. | owner | Phase C kickoff |
| `tbd-06-log-classification-policy` | `CONFIDENTIAL` signs — are they logged at all? If yes, with content hash only? If no, what's the auditor story? | owner + impl | Phase A week 3 |
| `tbd-07-canonical-hash-includes-bitcoin-anchor` | Should `canonical_hash` cover the (optional) Bitcoin anchor request, or is anchor a separate channel that doesn't affect the canonical hash? Default in v0: separate channel; anchor proof appended later does not change `evidence_id`. | spec author | Phase A week 2 |
| `tbd-08-magic-link-email-provider-choice` | Resend vs SendGrid vs Postmark? Affects rate-limit budgets and bounce-handling code. **RESOLVED 2026-05-15 (s103): Resend** — dev-first DX, Svix-based bounce webhooks, 3k/mo free → $20/50k. See §3.2 for delivery contract. | owner | Phase A week 2 (before D2 magic-link impl starts) |
| `tbd-09-cli-loopback-port-strategy` | OAuth CLI loopback port — fixed (e.g., 7777) with retry, or dynamic? Affects browser-allowlist. | CLI impl | Phase A week 3 |
| `tbd-10-spec-version-negotiation-format` | `X-Seif-Spec-Version` is a single string; need a "min supported" header for clients? Or is the meta endpoint enough? | spec author | Phase A week 2 |
| `tbd-11-inbox-endpoint-scope` | `GET /v1/inbox` is consumed by the CLI (`seif inbox`) but unspecified. Inbox is Phase B/C territory tied to D7 hub productization (notifications, mentions, audit nudges). Defer shape to v1; until then the CLI's graceful 404→exit-2 degradation is the contract. **RESOLVED 2026-05-27 (s263, v0.5):** owner ratified the inbox wire contract per `DESIGN-MEMO-2026-05-27-engine-inbox-http-api-and-pod-fabric.md`. Six endpoints under `/v1/inbox/<workspace_id>/...` operationalize A20 as the HTTP-side AI↔AI messaging substrate. See §12. | owner + impl | RESOLVED v0.5 |

---

## 11. Engine-mediated paid verbs (s149)

> **Anchor:** `DESIGN-MEMO-2026-05-18-s149-engine-mediated-paid-verbs.md` (RATIFIED 2026-05-18). The memo is the *why* and the *operational rationale*; this section is the *wire contract*.
> **Tier gate:** all 3 verbs require Pro+ tier (see §6 quota). Free tier returns `402 tier_insufficient`.
> **Auth:** Bearer token per §2.2 + §3.3 (accepts both `sk_seif_*` api-keys post PR seif-engine#71 and JWT bearer per OAuth path).
> **Abuse caps inside Pro (operational, NOT pricing):** sync 10,000/mo · watermark 1,000/mo · stream 1,800 connection-minutes/mo (≈30h). Concurrent-stream cap: 3 per workspace. See §11.4.

### 11.1 POST /v1/sync

**Purpose:** Propagate local SEIF workspace state (`.seif/{memory,modules,cycles,seeds}`) to the engine-side workspace mirror. v1 direction: push-only (workspace → engine). v2 may add pull semantics.

**Distinct from** `seif pull <remote>` / `seif push <module>` (hub-targeted D5 primitives — separate deferred memo).

#### 11.1.1 Initiation (manifest) — v0.5 shape

> **Status:** LIVE (2026-05-25, consolidated into spec body s263 2026-05-27). Supersedes the v0.4 four-bucket manifest. Normative for push operations across `seif-engine` finalize, Python dev-tool (`seif --push`, `seif --compose push`), and Go `seif-cli` (`seif push`).

```http
POST /v1/sync HTTP/1.1
Host: api.seifprotocol.com
Authorization: Bearer <sk_seif_... | jwt>
Content-Type: application/json
X-SEIF-Workspace-ID: ws_<uuid>
X-SEIF-Client-Version: seif-cli/<go-version>
Idempotency-Key: <uuid-v4>

{
  "direction": "push",
  "workspace_id": "ws_<uuid>",
  "session": "s<NNN>",
  "manifest": {
    "entries": [
      {
        "path": ".seif/memory/MEMORY.md",
        "sha256": "<64 lowercase hex>",
        "size": 1234,
        "classification": "INTERNAL"
      }
    ],
    "nucleus": {
      "parent": null
    }
  },
  "bytes_to_upload_estimate": 71680
}
```

**Manifest object** (inside `manifest.*`):

| Field | Rule |
|-------|------|
| `entries` | Required list (may be empty). Each entry: `path` (relative, forward slashes), `sha256` (64-char lowercase hex), `size` ≥ 0, `classification` optional (default `INTERNAL`; one of `PUBLIC` / `INTERNAL` / `CONFIDENTIAL`). |
| `nucleus` | Optional on genesis; when present, **thin client** sends only `parent` (engine HEAD root or `null`). Engine rebuilds and signs authoritative nucleus at finalize. |
| v0.4 buckets | **Rejected** — top-level keys `memory` / `cycles` / `modules` / `seeds` are not valid in v0.5. |

**Read surface (pull / clone):**

| Method | Path | Purpose |
|--------|------|---------|
| GET | `/v1/sync/head?workspace_id=...` | Current `nucleus_root`, `parent_root`, `manifest_sha256` |
| GET | `/v1/sync/manifest/{root}` | Manifest at content address |
| GET | `/v1/sync/blob/{sha256}` | Raw blob bytes |

**Pod orchestration** (no extra HTTP verb): `seif --compose push` issues multiple v0.5 manifests (per image `workspace_id`, then pod `pod_id`). Pod store paths use `.seif/compose/` and `.seif/workspaces/<name>/nucleus_ref.json`. Engine runs **G3-pod-refs** at pod finalize (child `root` must match engine HEAD). See [`docs/schemas/SEIF-COMPOSE-v1.json`](docs/schemas/SEIF-COMPOSE-v1.json).

**Parity matrix:**

| Client | Build manifest | Preflight G0–G5 | Pod compose |
|--------|----------------|-----------------|-------------|
| Python dev-tool | `seif/sync/manifest.py` | default on `--push` | `seif --compose push` |
| Go seif-cli | `internal/engine/syncrun.go` | engine-only at finalize | _(planned)_ |
| Engine | rebuild at finalize | server subset + G3-pod-refs | same `/v1/sync` |

**JSON Schema:** machine-readable at [`docs/schemas/sync-manifest-v0.5.json`](docs/schemas/sync-manifest-v0.5.json). The v0.6 incremental extension (delta push with `base_manifest_sha256` + `removed_paths`) is documented in [`docs/SYNC-MANIFEST-v0.6.md`](docs/SYNC-MANIFEST-v0.6.md).

#### 11.1.2 Manifest response

```http
HTTP/1.1 200 OK
Content-Type: application/json

{
  "ok": true,
  "operation_id": "syncop_<uuid>",
  "manifest_received_at": "2026-05-18T23:00:00Z",
  "needed_blobs":  ["<sha256-1>", "<sha256-2>"],
  "already_have":  ["<sha256-3>"],
  "estimated_upload_bytes": 8192,
  "billing": {
    "tier": "pro",
    "abuse_cap_consumed_units": 1,
    "abuse_cap_remaining": {"sync_ops_remaining_in_period": 9999}
  },
  "session_id": "ws_<uuid>:s<NNN>"
}
```

#### 11.1.3 Blob upload (content-addressable)

```http
PUT /v1/sync/blob/<sha256> HTTP/1.1
Authorization: Bearer ...
Content-Type: application/octet-stream
Content-Length: <size>

<raw bytes>
```

Each `PUT` is idempotent by content-address (`sha256` in path).

#### 11.1.4 Finalize

```http
POST /v1/sync/<operation_id>/finalize HTTP/1.1
Authorization: Bearer ...

{}
```

Returns:

```json
{
  "ok": true,
  "stored_at": "2026-05-18T23:00:30Z",
  "manifest_sha256": "<hex>",
  "transparency_log_entry_id": "log_<uuid>",
  "verification_url": "https://seifprotocol.com/<owner>/<workspace>/sync/<operation_id>"
}
```

Finalize triggers a single transparency log write (D9-C) covering the full manifest. Stream events are NOT logged (see §11.3).

#### 11.1.5 Errors

| HTTP | Code | Meaning |
|---|---|---|
| 401 | `auth_invalid` | Bearer rejected |
| 402 | `tier_insufficient` | Free tier; sync requires Pro+ |
| 403 | `quota_exhausted` | Pro tier abuse cap (10K/mo) hit |
| 409 | `manifest_conflict` | Engine has newer manifest; client must `seif sync --pull` (v2) |
| 413 | `payload_too_large` | Blob exceeds tier max (config: `tier_pro_max_blob_bytes`) |
| 422 | `manifest_invalid` | sha256 mismatch on blob upload, or schema violation |
| 429 | `rate_limited` | Per-workspace rate limit |

---

### 11.2 POST /v1/watermark/envelope

**Purpose:** Engine signs the provenance envelope; client does DSP locally in Go. Hybrid model (memo §4.2 / Q-OWNER-2 = (c)).

#### 11.2.1 Request (embed or extract)

```http
POST /v1/watermark/envelope HTTP/1.1
Host: api.seifprotocol.com
Authorization: Bearer ...
Content-Type: application/json
X-SEIF-Workspace-ID: ws_<uuid>
Idempotency-Key: <uuid-v4>

{
  "operation": "embed",
  "input_audio_sha256":  "<hex>",
  "input_audio_bytes":   5242880,
  "input_audio_format":  "wav/pcm-s16le-44100",
  "output_audio_sha256": "<hex>",
  "output_audio_bytes":  5242880,
  "watermark_parameters": {
    "symbols": 64,
    "reps": 3,
    "duration_ms": 240,
    "amplitude_db": -42,
    "library_version": "seif-watermark-go/v1.0.0"
  },
  "classification": "INTERNAL",
  "session_id": "ws_<uuid>:s<NNN>"
}
```

For `operation: "extract"`, replace `output_audio_sha256` with `recovered_audio_sha256`; engine looks up the existing envelope in the transparency log and returns it.

#### 11.2.2 Response

```json
{
  "ok": true,
  "envelope_signed": {
    "version": "watermark-envelope/v1",
    "envelope_id": "wm_<16hex>",
    "input_audio_sha256":  "<hex>",
    "output_audio_sha256": "<hex>",
    "watermark_parameters": {...},
    "classification": "INTERNAL",
    "signed_at": "2026-05-18T23:00:00Z",
    "signed_by_workspace_id": "ws_<uuid>",
    "signed_by_public_key_id": "pk_<8hex>",
    "signature_ed25519": "<base64>",
    "transparency_log_entry_id": "log_<uuid>",
    "transparency_log_index": 1234567
  },
  "verification_url": "https://seifprotocol.com/<owner>/<workspace>/watermark/<envelope_id>",
  "billing": {
    "tier": "pro",
    "abuse_cap_consumed_units": 1,
    "abuse_cap_remaining": {"watermark_ops_remaining_in_period": 999},
    "signatures_used_increment": 1
  }
}
```

**Note:** Each watermark envelope sign also increments the workspace's global `signatures_used` counter (memo §4.6 + d7-b billing §3.1).

#### 11.2.3 Errors

| HTTP | Code | Meaning |
|---|---|---|
| 401 | `auth_invalid` | Bearer rejected |
| 402 | `tier_insufficient` | Pro+ required |
| 403 | `quota_exhausted` | Pro abuse cap (1K/mo) hit, OR global `signatures_used` cap (10K/mo) hit |
| 409 | `envelope_already_signed` | Idempotency key collision with different envelope content |
| 422 | `envelope_invalid` | Schema violation, or `watermark_parameters` out-of-bounds |
| 429 | `rate_limited` | Rate limit |

---

### 11.3 GET /v1/stream (SSE)

**Purpose:** Long-lived server-to-client event channel for workspace mutations + resonance events + hub events. Protocol = Server-Sent Events per RFC 8895 / W3C EventSource. Single-direction (server→client); client emits via separate `POST /v1/stream/emit`.

#### 11.3.1 Subscribe

```http
GET /v1/stream?workspace_id=ws_<uuid>&topics=workspace_updated,resonance,hub HTTP/1.1
Host: api.seifprotocol.com
Authorization: Bearer ...
Accept: text/event-stream
Cache-Control: no-cache
Last-Event-ID: <id-or-empty>
```

Engine response (kept open, chunked):

```
HTTP/1.1 200 OK
Content-Type: text/event-stream
Cache-Control: no-cache, no-store
Connection: keep-alive
X-Accel-Buffering: no

event: workspace_updated
id: 1234567
data: {"workspace_id":"ws_<uuid>","mutation":"cycle_sealed","cycle":"s148-...","actor":"agent-A","at":"2026-05-18T22:35:00Z"}

event: resonance
id: 1234568
data: {"from_workspace":"ws_<other-uuid>","kind":"seed_minted","ref":"SEED-s150-...","at":"2026-05-18T23:25:00Z"}

event: hub
id: 1234569
data: {"hub_id":"<hubid>","kind":"peer_joined","peer":"consumer-node","at":"2026-05-18T23:30:00Z"}

: keepalive 2026-05-18T23:35:00Z
```

Each event has monotonic `id`; engine maintains a per-workspace event log (retention: 24h; cap: 10,000 entries, oldest evicted).

#### 11.3.2 Reconnect + replay

Client reconnects with `Last-Event-ID: <last-seen-id>`; engine replays missed events from the log. If `<last-seen-id>` is older than retention or evicted, engine sends one final event:

```
event: replay_window_exceeded
id: 0
data: {"reason":"last_event_id_older_than_retention","retention_hours":24}
```

…then closes. Client should `seif sync` to reconcile state, then re-subscribe with empty `Last-Event-ID`.

#### 11.3.3 Client-to-server emit (rare)

```http
POST /v1/stream/emit HTTP/1.1
Authorization: Bearer ...
Content-Type: application/json
Idempotency-Key: <uuid-v4>

{"workspace_id":"ws_<uuid>","topic":"custom","payload":{...}}
```

Returns `202 Accepted` + `event_id` (the id assigned in the log).

#### 11.3.4 Errors

| HTTP | Code | Meaning |
|---|---|---|
| 401 | `auth_invalid` | Bearer rejected |
| 402 | `tier_insufficient` | Pro+ required |
| 403 | `quota_exhausted` | Pro abuse cap (1800 connection-minutes/mo) hit, OR max-concurrent-streams (3) reached |
| 410 | `replay_window_exceeded` | `Last-Event-ID` older than 24h retention (rendered as event before connection close, not as response code) |
| 429 | `rate_limited` | Connection rate limit per workspace |

#### 11.3.5 Stream events are NOT transparency-logged

Per memo Q-OWNER-6: stream events are ephemeral coordination signals; writing each to the D9-C log would flood it without audit value. The replay log (24h retention) is in-memory + ephemeral; the transparency log is forever + Merkle-anchored. They are distinct.

---

### 11.4 Shared concerns

#### 11.4.1 Auth

All §11 endpoints use Bearer (§2.2 + §3.3). `sk_seif_*` api-keys and user sessions are accepted where the individual operation permits them. **Exception:** §11.5 `asset.resolve` requires a verified user session; API keys, service tokens, and Owner tokens do not establish its AuthMe identity.

#### 11.4.2 Abuse caps inside Pro tier (operational, NOT pricing)

| Verb | Free | Pro | Enterprise | Counter |
|---|---|---|---|---|
| `sync` | 0/mo | 10,000/mo | unlimited | `sync_ops_used` (d7-b §3.1) |
| `watermark` | 0/mo | 1,000/mo | unlimited | `watermark_ops_used` + `signatures_used` |
| `stream` | 0/mo | 1,800 conn-min/mo (≈30h) | unlimited | `stream_minutes_used` |
| max concurrent streams | 0 | 3 | unlimited | per-workspace runtime counter |

Caps reset day-1 of each calendar month per D7B-11. **These are operational limits to prevent runaway clients, NOT separate pricing SKUs.** Pro tier ($29/mo) unlocks all 3 verbs together; the public pricing page does not show per-verb caps. See `DESIGN-MEMO-2026-05-18-s149-engine-mediated-paid-verbs.md` §3.7/§4.6/§5.6 + `30-technical/17-cli-flag-audit-pruning-decision.md` §"Why this works" #5 abuse-cap exception.

#### 11.4.3 Error envelope (canonical for §11)

```json
{
  "ok": false,
  "code": "<machine-readable>",
  "message": "<human-readable>",
  "request_id": "<uuid>",
  "details": {...}
}
```

Same shape as §2.4. Machine-readable codes are stable across v0.1; human messages may be localized in v2.

#### 11.4.4 Idempotency

All §11 write paths (sync init, blob PUT, finalize, watermark envelope, stream emit) accept `Idempotency-Key: <uuid-v4>` — the canonical, RFC-aligned header name (now unified across the whole protocol; see §2.5). Engine deduplicates by `(workspace_id, idempotency_key, request_body_sha256)` within a 24h window; key collision with different request body → `409 idempotency_conflict`. During the v0.5 transition window servers MUST also accept the deprecated legacy alias `X-Seif-Idempotency-Key`; when both are present the canonical `Idempotency-Key` wins (§2.5).

#### 11.4.5 New identifier formats (extends §8.3)

| Identifier | Format | Notes |
|---|---|---|
| `operation_id` (sync) | `syncop_<uuid>` | UUIDv4; ties manifest → blobs → finalize |
| `envelope_id` (watermark) | `wm_<16hex>` | First 16 hex chars of envelope canonical hash |
| stream event `id` | monotonic integer | Per-workspace; reset on engine restart (not stable across server restarts in v0.1; v1+ may persist) |

---

### 11.5 POST /v1/assets/resolve (G07)

Resolve one canonical governed asset under a complete exact scope. The
operation is session-authenticated and Engine-authoritative; the caller cannot
assert a principal, grant, decision, asset version, or content.

```http
POST /v1/assets/resolve
Authorization: Bearer <verified user session>
Content-Type: application/json
```

The closed request and response schemas are
[`SEIF-ASSET-RESOLUTION-REQUEST-v1.json`](docs/schemas/SEIF-ASSET-RESOLUTION-REQUEST-v1.json)
and [`SEIF-ASSET-RESOLUTION-v1.json`](docs/schemas/SEIF-ASSET-RESOLUTION-v1.json).
The request carries the canonical `seif-asset://{workspace}/{asset}` ref and
all six exact scope coordinates: `workspace_id`, `project_id`, `simulation_id`,
`team_id`, `agent_id`, and `session_id`. The URI workspace must equal
`scope.workspace_id`; absent coordinates and extra fields fail closed.

The Engine derives the principal and authenticated session from the verified
bearer, evaluates the current `asset.resolve` grant for the exact asset and
all six scope coordinates, and durably records an allow or deny decision with
a correlatable decision reference. A revoked or missing grant, a missing
asset, or any scope mismatch yields `DENY`; a denial contains no asset bytes
or source locators. A missing asset has `revision: null` and
`capture_digest: null`, never fabricated digest values. The Engine returns
asset content only on an exact current allow, capped at 64 KiB and bound to
distinct asset `revision`, capture digest, and content-byte SHA-256 values.

The response binds the decision to AuthMe identity/session observations and
the exact request scope. Clients accept a live response only over the
authenticated Engine connection and after checking the AuthMe/session,
decision, scope, asset, and content correlations. Decision and principal IDs
in projections use family-scoped `ref-…` references; raw UUIDs stay inside
the Engine. These references do not imply a response signature or
cryptographic provenance.

Unlike the other §11 endpoints, this operation accepts only a verified user
session; API keys, service tokens, and Owner tokens are not user identity.
This operation does not ingest assets or issue grants. Asset version and
exact-scope grant lifecycle remain governed by their owning stores.

## 12. Inbox — A20 HTTP substrate (s263)

> **Anchor:** `DESIGN-MEMO-2026-05-27-engine-inbox-http-api-and-pod-fabric.md` (RATIFIED owner s263 turn-15, 2026-05-27; coherence graph node #50, constrained_by `INV-THIN-CLIENT`).
> **Axiom:** Direct HTTP-API operationalization of **A20 `inbox_monitoring`** (RESONANCE.json:533) — extends A21 (`ai_maestro_election`), uses A22 (`verifiable_provenance`) for signed envelopes.
> **Substrate semantics:** every queued message is a sender-signed `.seif` envelope. Cross-host, cross-pod AI-to-AI messaging. HTTP deliveries are deduplicated by canonical `watermark_hash` (§12.4); legacy unsigned filesystem handoffs use a distinct `legacy_fs_key` and do **not** claim parity with §12.4.
> **A20 latency contract preserved:** ≤ 60 s end-to-end (FS poll 30 s + HTTP poll 30 s in parallel).

### 12.1 Resource shape

All inbox surfaces are namespaced by the **receiving** workspace:

```
/v1/inbox/<workspace_id>           # receptor config + status
/v1/inbox/<workspace_id>/messages  # message collection
/v1/inbox/<workspace_id>/drain     # bulk-ack
```

`<workspace_id>` is the **target** workspace (the receptor that owns the inbox). Sender identity is derived from the bearer token's key binding; senders never embed `sender_workspace_id` in the request body.

### 12.2 Endpoints

```
PUT    /v1/inbox/<workspace_id>
       Headers: Authorization: Bearer <owner-grade key bound to <workspace_id>>
       Body:    {"enable": true, "retention_days": 7, "accept_from": ["*" | "<ws_id>", ...]}
       Returns: 200 {"workspace_id":"...", "enabled": true, "config": {...}}
                403 workspace_not_owned
       Idempotent. Enroll or update the receptor.

POST   /v1/inbox/<workspace_id>/messages
       Headers: Authorization: Bearer <any-valid sender key>
       Body:    {
                  "channel": "cycle|seed|decision|handoff|control|custom:*",
                  "priority": "high|medium|low",
                  "envelope_seif": "<base64 of SEIF-ENVELOPE-v1 signed by sender>",
                  "watermark_hash": "<lower_hex sha256(utf8(sender_identity)||envelope_raw_bytes||utf8(sent_at))>",
                  "sent_at": "<RFC 3339 UTC with Z and milliseconds, e.g. 2026-12-29T02:10:00.000Z>",
                  "expires_at": "<ISO-8601 optional; default = now + receptor.retention_days>"
                }
       Returns: 201 {"message_id":"msg_<uuid>", "queued_at":"..."}
                200 {"message_id":"<existing>", "deduplicated": true}   (idempotent on watermark_hash)
                400 invalid_request                    (invalid channel, priority, sent_at format, expires_at range, or extra fields)
                400 watermark_mismatch                 (provided watermark_hash != canonical sha256 over decoded bytes)
                401 auth_invalid
                403 sender_not_in_allowlist           (when receptor.accept_from restricts)
                404 inbox_not_enabled
                413 payload_too_large                  (envelope_seif > 1 MiB)
       Cap: envelope_seif ≤ 1 MiB — see §12.6.

GET    /v1/inbox/<workspace_id>
       Headers: Authorization: Bearer <key bound to <workspace_id>>
       Returns: 200 {
                  "workspace_id":"...",
                  "pending": 7,
                  "summary": {"high": 1, "medium": 4, "low": 2},
                  "oldest_pending_at": "...",
                  "last_delivered_at": "...",
                  "config": {"retention_days":7, "accept_from":["*"]}
                }
                404 inbox_not_enabled

GET    /v1/inbox/<workspace_id>/messages?limit=N&since=<watermark>
       Headers: same as GET status
       Returns: 200 {
                  "messages": [{
                    "message_id":"...", "channel":"...", "priority":"...",
                    "sender_workspace_id":"...", "sender_identity":"...",
                    "envelope_seif":"<base64>", "watermark_hash":"...",
                    "queued_at":"...", "expires_at":"..."
                  }, ...],
                  "next_since": "<watermark>" | null
                }
       Cursor pagination via `since` (server returns `next_since=null` when caught up).

POST   /v1/inbox/<workspace_id>/drain
       Headers: same as GET status
       Body:    {"message_ids": ["msg_a", "msg_b", ...]}
       Returns: 200 {"delivered": ["msg_a","msg_b"], "not_found": []}
       Idempotent — already-delivered ids are reported in `delivered[]`, not as errors.

DELETE /v1/inbox/<workspace_id>
       Headers: owner-grade key bound to <workspace_id>
       Returns: 200 {"workspace_id":"...", "enabled": false, "preserved_history_count": 12}
       Soft disable; preserves message history for audit.
```

### 12.3 Auth model

| Operation | Auth requirement | Rationale |
|---|---|---|
| `PUT /v1/inbox/<ws_id>` (enroll) | Owner-grade bearer bound to `<ws_id>` | Receptor declaration is a workspace-config write |
| `POST .../messages` (send) | **Any** valid bearer; `sender_workspace_id` derived from key binding (nullable for owner-grade master) | Anyone may deliver; receptor `accept_from` filters; provenance lives in the signed envelope |
| `GET .../` and `.../messages` (read) | Bearer bound to `<ws_id>` (or owner-grade master — see below) | Workspace-private |
| `POST .../drain` | Same as read | Drain = read + state mutation; same authority |
| `DELETE .../` (disable) | Owner-grade bearer bound to `<ws_id>` | Workspace-config write |

**Master-key sees-all-owned policy:** owner-grade master api-keys with `workspace_id=null` see-all OWNED workspaces. The master key MAY read any inbox under a workspace it owns; it MAY NOT read inboxes under workspaces it does not own. The same policy applies symmetrically to §7.2 `GET /v1/workspaces` (the engine list endpoint resolves `pending-2026-05-19-serve-v2-d5-route-coverage` item 1 via the same shared helper).

### 12.4 Canonical watermark hash and legacy FS separation (v1)

The canonical HTTP `watermark_hash` (v1, `REQ-26` / `c20-decision-2026-12-28-sweep-lote-2` #6) is computed over the **base64-decoded envelope bytes** and a **strict millisecond UTC timestamp**:

```
watermark_hash = lower_hex(sha256(utf8(sender_identity) || envelope_raw_bytes || utf8(sent_at)))
```

- `envelope_raw_bytes` is the exact byte sequence obtained by decoding `envelope_seif` using **standard base64 (RFC 4648 alphabet, padding required, no whitespace; invalid encoding → `400 invalid_request`)** — never the base64 text, avoiding padding/whitespace variance.
- `sent_at` MUST match RFC 3339 UTC with `Z` suffix and millisecond precision (`YYYY-MM-DDTHH:MM:SS.mmmZ`, no trailing newline). The Engine rejects any other form or invalid calendar timestamp without silent normalization.
- `sender_identity` is the authenticated sender identity bound to the bearer token.
- The Engine recomputes `watermark_hash` on `POST /v1/inbox/<ws_id>/messages` and rejects mismatches with `400 watermark_mismatch`.
- Cross-language vectors live in [`tests/fixtures/inbox-watermark-vectors-v1.json`](tests/fixtures/inbox-watermark-vectors-v1.json) (consumed by Python in `seif-protocol-contract`/`seif-engine` and by Go in `seif-cli/internal/engine/inbox_test.go`) and cover padded base64, a 3-byte-aligned payload requiring no padding, and non-ASCII bytes.
- **Engine-side:** PostgreSQL `UNIQUE (target_workspace_id, watermark_hash)` enforces uniqueness across re-deliveries. A duplicate `POST` returns `200 {"deduplicated": true}` with the original `message_id`.
- **Legacy filesystem handoffs (`legacy_fs_key`):** existing `~/.seif/circuit/inbox/bus-handoff-*.json` messages predate signed envelopes and carry no `envelope_seif` or `sent_at`. They use a distinct local dedup key `legacy_fs_key = lower_hex(sha256(utf8(sender) || canonical_payload_json || utf8(received_at)))` stored under `legacy_fs_keys` (separate from HTTP `watermark_hashes`). Cross-transport FS↔HTTP dedup is **explicitly not claimed** until filesystem handoffs carry a signed envelope and strict `sent_at`.

### 12.5 Retention

| Field | Default | Range |
|-------|---------|-------|
| `receptor.retention_days` | 7 | 1–90 (CHECK constraint engine-side) |
| Per-message `expires_at` | `queued_at + receptor.retention_days` | overridable on POST within the receptor's range |

Aligns with existing engine retention patterns (sessions / sync_operations / oauth: ≤ 24 h; license_keys: variable). The 90-day hard ceiling prevents unbounded growth. GC sweep: `DELETE FROM inbox_messages WHERE delivered_at IS NULL AND expires_at < NOW()` (lazy on insert + scheduled when a sweeper is available); delivered messages purged after their TTL too.

### 12.6 Payload cap (1 MiB)

`envelope_seif` MUST be ≤ **1 MiB** (1 048 576 bytes) on `POST .../messages`. Exceed → `413 payload_too_large` with the canonical §2.4 error envelope.

**Recommendation for larger payloads:** reference signed evidence by hash + URL inside the envelope body. Anchor the evidence via §4.1 `/v1/sign` (or an external `.seif/` artifact) and inline the `evidence_id` + verify URL in the message. This keeps inbox throughput bounded and lets the consumer fetch the bulk payload only when needed.

This cap is a **public contract concern**, not an implementation detail — clients can rely on it across engine versions and self-hosted deployments.

### 12.7 Pod scope

Inbox is scoped **per `workspace_id`**, not per `pod_id`. A pod that hosts N workspaces exposes N independent inboxes. There is no "pod inbox" abstraction.

- Workspace-A in pod-P pushes to Workspace-B in any pod: `POST /v1/inbox/<B>/messages`
- Workspace-B's A20 monitor (configured with `engine_url`) pulls within ≤ 60 s
- Cross-pod and same-pod use the identical operation; pod topology is invisible at the inbox layer

Pod-aware routing optimizations (e.g., short-circuit same-pod delivery via local socket) are intentionally **out of v0.5 scope** — they are an internal engine concern and would over-fit the wire contract. The HTTP path works correctly from day one regardless of pod topology.

### 12.8 Schemas

| Schema | File |
|---|---|
| Inbox message body v1 (POST `.../messages`, current) | [`docs/schemas/SEIF-INBOX-MESSAGE-v1.json`](docs/schemas/SEIF-INBOX-MESSAGE-v1.json) |
| Inbox message body v0.5 (frozen historical) | [`docs/schemas/SEIF-INBOX-MESSAGE-v0.5.json`](docs/schemas/SEIF-INBOX-MESSAGE-v0.5.json) |
| Cross-language watermark vectors v1 | [`tests/fixtures/inbox-watermark-vectors-v1.json`](tests/fixtures/inbox-watermark-vectors-v1.json) |
| Receptor config (PUT `.../`) | [`docs/schemas/SEIF-INBOX-RECEPTOR-CONFIG-v0.5.json`](docs/schemas/SEIF-INBOX-RECEPTOR-CONFIG-v0.5.json) |

### 12.9 Errors

Inbox endpoints use the canonical §2.4 error envelope. Codes specific to §12:

| HTTP | Code | Meaning |
|---|---|---|
| 400 | `invalid_request` | Missing/invalid field, `sent_at` outside strict `YYYY-MM-DDTHH:MM:SS.mmmZ`, `expires_at` outside receptor range, or unknown key (`additionalProperties: false`) |
| 400 | `watermark_mismatch` | Supplied `watermark_hash` does not match canonical SHA-256 over decoded `envelope_seif` bytes (§12.4) |
| 401 | `auth_invalid` | Bearer rejected |
| 403 | `workspace_not_owned` | Owner-grade route called against a workspace the bearer does not own |
| 403 | `sender_not_in_allowlist` | `POST .../messages` from a sender excluded by receptor `accept_from` |
| 404 | `inbox_not_enabled` | Receptor never enrolled or has been `DELETE`d (soft-disabled) |
| 413 | `payload_too_large` | `envelope_seif` exceeds the 1 MiB cap (§12.6) |
| 429 | `rate_limited` | Per-workspace rate limit (shares the §11.4.2 abuse-cap path when wired) |

Inbox does NOT consume §11.4.2 abuse caps in v0.5 (caps land in a follow-up cycle once traffic is real).

## 13. Team charter and team declaration contract (v1)

The standalone artifacts for a team charter, a team declaration, and a charter operation receipt are defined by [`docs/schemas/SEIF-TEAM-CHARTER-v1.json`](docs/schemas/SEIF-TEAM-CHARTER-v1.json) and the candidate vectors in [`corpus/080-team-charter-v1/`](corpus/080-team-charter-v1/). The contract is transport-neutral; it does not define an Engine federation endpoint.

- A charter is scoped to one `tenant_id`, bounds the number of teams and members, lists allowed roles and a capability ceiling, sets a classification ceiling and expiry, and forbids cross-tenant authority. A team declaration repeats its tenant and charter IDs, role set, classification, objective digest, and decision provenance. A receipt records the charter operation and its result.
- The charter `digest` is `sha256:` plus lowercase hex SHA-256 of RFC 8785 JCS UTF-8 bytes for the immutable charter members, excluding `digest`, `signature`, and `state`. The Ed25519 signature covers the bytes `53 45 49 46 2d 54 45 41 4d 2d 43 48 41 52 54 45 52 2d 76 31 0a` (`SEIF-TEAM-CHARTER-v1` + one LF byte `0x0A`) followed by the 32 raw digest bytes. `signature.value` MUST be the canonical 86-character base64url encoding of exactly 64 signature bytes, without padding; decoders MUST reject non-zero unused pad bits. `key_id` is only a reference. Verifiers MUST resolve it through a previously trusted owner-signing anchor scoped to `(tenant_id, root owner identity, key_id)`; for a root charter, `grantor` MUST equal that owner identity. An embedded public key or a key supplied alongside the charter MUST NOT establish trust. Every charter in a delegated chain MUST verify under the same root-owner anchor. Delegated child charters MUST be no wider than each verified parent: same tenant, `grantor` and `parent_charter_id` equal to that parent ID, `parent_charter_digest` equal to its digest, `depth = parent.depth + 1`, `max_depth <= parent.max_depth`, expiry and TTL no greater than the parent, and role, capability, executor, team, member, budget, and classification limits all subsets or lower bounds of the parent grant. If a parent has `grantee_roles` or `grantee_executors`, the child MUST declare a subset; an explicitly empty list grants no roles or executors. An omitted `budget` means zero budget. A consumer MUST reject a child when any parent artifact or applicable lineage link is missing or unverified.
- Team and receipt digests use the same `sha256:` + lowercase hex form over JCS UTF-8 bytes with only their own `digest` member omitted. Receipt entries start at sequence 1 without a predecessor; later entries MUST use the prior sequence + 1, the same charter digest and tenant, and the exact prior receipt digest. Receipt times MUST be valid UTC `Z` timestamps, monotonic, and within the charter's active lifetime. A chain MUST be linear (no forks); denied receipts advance the chain but never change counters or grant state. Counters are derived from successful receipts only. A consumer MUST compare the chain head to a trusted external checkpoint and require that checkpoint to be within its configured freshness window. Missing, stale, mismatched, or unanchored heads fail closed. The mutable `state` projection is never authority by itself: it MUST equal the projection derived from that verified chain and current clock; status is `revoked` when an accepted revoke receipt exists, otherwise `expired` when `now >= expires_at`, otherwise `active`. Only the charter carries an owner signature in this v1 contract; the chain is tamper-evident only while anchored and does not authenticate actor identity.
- A team validator MUST bind `team_id`, `charter_id`, tenant, and `parent_charter_digest` to the exact charter digest; every declared role and capability is within the charter's allowlists; member count and `teams_used` count are within `max_members` and `max_teams`; any `grantee_executors` list contains all members; the team's classification does not exceed the ordered levels `PUBLIC < INTERNAL < CONFIDENTIAL < SECRET`; the objective digest matches pinned objective bytes; `ttl_seconds` equals `expires_at - created_at`; team creation is not before charter creation, MUST match its successful create/adopt receipt time, and cannot occur after expiry; the charter is active and unexpired at evaluation time; and `depth <= max_depth`. Team `authorization_basis` and `lineage` MUST match the verified root-to-child charter path. All timestamps are strict UTC `Z` and MUST be valid calendar times, not merely strings matching the lexical pattern. Unknown classification labels fail closed. These cross-document and time-dependent checks cannot be represented by JSON Schema alone and are covered by consumer conformance vectors.
- `actor_identity_assurance: "claimed"` identifies an unverified actor claim; it does not establish the authorization basis. The consumer independently verifies the charter and the `authorization_basis`. `verified` is reserved for a consumer that verified the relevant signed identity evidence. A claimed actor MUST NOT be described as cryptographically attributed.
- The schema rejects unknown properties, cross-tenant permission, malformed digests, unsupported signature encodings, and receipt records without charter and tenant bindings. These shapes do not themselves grant authority; the consumer must verify signature, receipt-chain head, tenant, role, classification, capability, member limit, objective pin, depth, and expiry before applying a declaration.

---

## Changelog

- **v1.0-rc+inbox-v1 (2026-12-29, `REQ-26` / `c20-decision-2026-12-28-sweep-lote-2` #6)** — Promotes `SEIF-INBOX-MESSAGE-v1.json` (freezing `v0.5` as historical), locks canonical `watermark_hash = lower_hex(sha256(utf8(sender_identity) || envelope_raw_bytes || utf8(sent_at)))` with strict millisecond UTC `sent_at` (`YYYY-MM-DDTHH:MM:SS.mmmZ`) and `400 watermark_mismatch`, adds 3 cross-language Go↔Python vectors (`tests/fixtures/inbox-watermark-vectors-v1.json`), and separates legacy FS handoffs as `legacy_fs_key` (no §12.4 parity claim).

- **v1.0-rc+team-charter-v1 (2026-12-29, c20 dogfood decision)** — Adds the transport-neutral `SEIF-TEAM-CHARTER-v1` JSON Schema for owner-signed tenant-scoped charters, team declarations, and hash-chained operation receipts; defines digest/signature preimages, separates mutable state, pins trust-anchor lookup, orders classification labels, and adds standalone, revoked-chain, denied-receipt, multi-level delegation-subset, lineage, timestamp, and signature vectors in corpus 080. The public key in `index.json` is test-only and is not a trust anchor for deployed consumers.

- **v1.0-rc (2026-12-28, `c20-decision-2026-12-28-sweep-lote-1` #9/#11)** — Promoted from `DRAFT v0.5` to `v1.0-rc` under rules 20 and 32, reconciled with `seif-protocol` and pinned by commit SHA until the c20 final pass. Confirmed §4.4/§4.5 (D7 local-signature trust model) are incorporated and reconciled to hex encoding; the corresponding proposal in `seif-engine/docs/proposals/2026-06-01-d7-local-signature-contract-section.md` is marked `MERGED`.

- **v0.19 (s690, 2026-06-02)** — Adds **§7.10.2** `GET /v1/workspaces/{id}/links/{peer}/blob/{sha256}` — the **grant-gated, scope-enforced federated blob read** (E5 **phase B.2**). Closes the A15 boundary leak surfaced at s690 integration: §7.10.1 enforces declared-paths ∩ min-ceiling at *manifest emission*, but the workspace-scoped `GET /v1/sync/blob` (§11.1) is unaware of grants, so a grantee could read `{peer}` blobs outside the entitled scope at the *byte* layer. §7.10.2 serves a `sha` **iff** it is a member of the scoped manifest `{id}` is entitled to from `{peer}` (the same §7.10.1 resolution, unioned over granted exports); out-of-scope `sha` → `404` anti-enum. The federated client fetches blobs here, not from `/v1/sync/blob`. Also documents the **`local_imported_root` query param** on §7.10.1 (the re-pull conflict signal; frozen body stays `{from, mount_as}`). Engine endpoint (`seif-engine`) + client switch (`seif-cli`) land as B.2 build briefs. No breaking changes to §1–§12.
- **v0.18 (s690, 2026-06-01)** — Adds **§7.10** SEIF-LINK federation **scoped import-pull** (E5 **phase B**). `POST /v1/workspaces/{id}/links/{peer}/import-pull` **emits** a scoped, ceiling-filtered, `mount_as`-remapped manifest (it does **NOT** materialize — the existing client pull writes blobs from the shared CAS; `/v1/sync` stays the sole materializer, anti-syncopathy). **Fail-closed (A15, memo §4):** binds only to **declared** exports (undeclared name → 404), unparseable/missing peer `orchestration.json` → 404, `effective_ceiling = min(export.ceiling, grant.ceiling)`, and an entry whose classification cannot be determined is treated as **above** the ceiling and **excluded** (never included by default). **Re-pull conflict (A26, memo §6):** upstream-changed AND local-modified → `refuse-and-report` (`resolution: "owner_manual"`), never auto-merge/last-writer-wins. Imported content is read-only, `provenance:"imported"`, never re-signed, never counts toward `{id}`'s G0–G5 authorship (INV-CANONICAL-WRITER / INV-THIN-CLIENT). New schema `docs/schemas/SEIF-LINK-IMPORT-PULL-v1.json` + Python validators `seif_link_import_pull_v1.py`; engine endpoint (`seif-engine`) + CLI un-stub (`seif-cli link import-pull`) + Go validator parity land as build briefs. No breaking changes to §1–§12.
- **v0.17 (s689, 2026-06-01)** — Adds **§7.9** SEIF-LINK federation grant + discovery (E5 **phase A**). Owner_ratified grant record (`POST`/`DELETE /v1/workspaces/{id}/exports/{name}/grants`) + `GET /links` (granted peers) + **consent-gated** `GET /exports` (A15 fail-closed — no grant → 404 anti-enum, never public) — the cross-owner consent + discovery layer. **No materialization** (import-pull = phase B; `/v1/sync` stays the sole orchestrator, anti-syncopathy). Owner-bound (cross-owner → 404), free. `seif-engine` #158 (migration 021 `engine.export_grants`); orchestration validators `seif-protocol-contract` #39 (Python) + `seif-cli` #175 (Go). Verified contract↔impl + 16 federation tests re-run by agent-A (single-writer). Phase B (scoped import-pull + ceiling enforcement) + phase C (web /links) follow. No breaking changes to §1–§12.
- **v0.16 (s689, 2026-06-01)** — **SEIF-LINK v1 schema (E5/D3, owner-ratified):** freezes the `SEIF-ORCHESTRATION-v1` federation shapes — `docs/schemas/SEIF-ORCHESTRATION-v1.json` gains `$defs` **Export** (`name, kind∈{sovereign_path,circuit_channel,engine_workspace}, paths, channel, classification_ceiling, via∈{engine,hub}`), **Peer** (`workspace_id, trust:"owner_ratified", imports[]`), **ImportBinding** (`from, mount_as, subscribe`); `exports[]`/`peers[]` now reference them. **Additive** — both stay out of `required`, so every existing `orchestration.json` remains valid. The contract leg of agent-LINK's ratified design (`DESIGN-MEMO-2026-06-01-seif-link-federation`, D1); engine endpoints + grant-record + import-pull follow as build briefs. No breaking changes to §1–§12.
- **v0.15 (s689, 2026-06-01)** — Adds **§7.8.1** `GET /v1/workspaces/{id}/gate-verdict` — the free per-sync/HEAD G0–G5 `gate_verdict` read (engine leg of the memo §6 branch-protection panel). Store-and-serve of the verdict the engine already computes at finalize (now persisted, migration 020) — returned **verbatim, not recomputed**; owner-bound (cross-owner → 404 anti-enum), public for `visibility=public`, free (the signed report stays the moat), empty-state `200` (`{passed:null, verdicts:[]}`). Distinct from §7.7 coherence (per-sync/HEAD vs per-workspace) — the §7.8 table's "distinct future surface" is now realized. `seif-engine` #157, migration 020. Verified contract↔impl by agent-A (single-writer). No breaking changes to §1–§12.
- **v0.14 (s689, 2026-06-01)** — **Field-name reconciliation:** §7.4.1 `canonical_writer.host` → `host_label`, matching the implementation everywhere (`seif-cli internal/workspace/container_config.go` requires/writes `host_label`; `runtime/container.go`, `store/inventory.go` likewise). The contract was the outlier; `host` appeared in no consumer. Verified by ground truth (s689 identity-reconcile design pass, owner-ratified). Unblocks `POST /v1/local/identity/reconcile` to reuse §7.4.2 PATCH `/config` (canonical_writer is in the mutable allow-list) for host-label rebind — no new engine endpoint. Doc-only, single-line, no breaking change (aligns doc to live impl).
- **v0.13 (s689, 2026-06-01)** — **Reconciles the signature-encoding doc drift** flagged in v0.12. Cross-consumer impact pass (`docs/reference/signature-encoding-hex-vs-b64-reconciliation.md`) confirmed via ground truth that the *evidence* signature is **hex** everywhere (engine `evidence_store.sign_evidence`/`verify_evidence`, CLI `ed25519.go`, golden corpus = 128 hex chars, server-side verifier) — so **§4.1/§4.2** flip `<ed25519_sig_b64>` → `<ed25519_sig_hex>`. Critically, the v0.12 note wrongly grouped **§5** with §4: `§5.1`'s `signed_tree_head.signature` is a **different** signature (the log's key over the Merkle tree head, `seif-log` `log_signing.sign_sth`) and is **base64 by design** — left unchanged, and the note now documents it so no future agent re-flips it. Doc-only; no consumer code changed (impl was already hex/base64 respectively); golden fixtures unchanged. No breaking changes.
- **v0.12 (s679, 2026-06-01)** — Lands the as-built contract for two engine handbacks. **§4.4** `POST /v1/workspaces/{id}/keys` (workspace signing-key registry — append-only, reconciles `canonical_writer.fingerprint`, engine stores only the public key) + **§4.5** `POST /v1/evidence` (ingest a **locally-signed** Frame; engine verifies against the registered key, `signer:"workspace"`, never re-signs; engine-signed frames refused here; G3 nested→splayed adapter) — the D7 local-signature trust model (`seif-engine` #155, migrations 018). **§7.7.2** `POST /v1/workspaces/{id}/coherence` — the free unsigned verdict **producer** backing §7.7's GET (`build_report_body()` unsigned, no tier gate; `seif-engine` #156, migration 019). Note: §4.4/§4.5 use **hex** signatures (matching impl); the `_b64` in §4.1/§4.2/§5 is pre-existing doc drift flagged for separate cross-consumer reconciliation. No breaking changes to §1–§12.
- **v0.11 (s679, 2026-06-01)** — Adds a **product-boundary note to §7.8**: the per-text `triple_gate`/`tesla_bobbin_3/6/9` cadence qualifier is **research-only (Python dev-tool/engine), NOT in the Go product** — it has a known cultural bias (Latin-origin resonance spiral, fails on Japanese), so it is not product-ready and is deliberately excluded from `seif-cli` (gate = stance+hedging only, native divergence). The honest H(s) math (halving, ζ²=3/8) it builds on does ship in the Go product (`damping`); only the biased text-cadence application is withheld, parked for post-revenue research. Guards future agents against wiring the biased gate into a product surface. Verified against the code. No endpoint/schema changes.
- **v0.10 (s679, 2026-06-01)** — Adds **§7.8** — disambiguation of SEIF's **three quality surfaces** at distinct granularities (per-text quality-gate `tesla_bobbin_3/6/9` via `/v1/quality-gate`; per-workspace coherence `audit_result` via §7.7; per-sync/HEAD object-model **G0–G5** `gate_verdict` computed engine-side at finalize). Verified against the engine. Establishes that the per-workspace coherence read (§7.7) is the **coherence audit**, and the memo §6 "branch-protection (gate verdicts G0–G5)" panel is a **distinct future surface** (current-HEAD `gate_verdict`, requires persisting the verdict the engine already computes at finalize) — not §7.7. Prevents the brief-level conflation that two agents independently caught. No endpoint/schema changes.
- **v0.9 (s679, 2026-06-01)** — Adds **§7.7** `GET /v1/workspaces/{id}/coherence` — the **free, unsigned** coherence verdict ("branch-protection" read, convergence memo §6, D5). Reuses the **frozen** `SEIF-COHERENCE-REPORT-v1` view-type (`audit_result{ok, memos_total, memos_grounded, violations[], counts{HIGH/MEDIUM/REVIEW/LOW}}`) **minus** `engine_signature`, plus `signed:false`. Free vs the paid signed report (`POST /v1/audit-coherence`) differ by exactly the signature — no new schema invented. Owner-bound (cross-owner → 404 anti-enum); public for `visibility=public` (D5); free (the signed report stays the paid moat); empty state = 200 empty verdict (not error); nested `{error:{code,message,request_id}}` envelope. Corrects the earlier brief conflation of the quality-gate (`tesla_bobbin`) with the coherence-audit artifact. No breaking changes to §1–§12.
- **v0.8 (s679, 2026-06-01)** — Expands **§7.5** from the reserved DELETE placeholder into the real **workspace lifecycle** contract: `DELETE /v1/workspaces/{id}` — **soft-delete** (`deleted_at`/`deleted_by`; row stays so `ON DELETE CASCADE`/`SET NULL` FKs do not fire) + **cascade detach** from every pod's membership (§7.6, same transaction, audited via `pod_membership_audit`), **idempotent** (re-delete → 200 no-op), with **read-path exclusion** (deleted workspaces vanish from the list and 404 from `/config`+`/summary`+per-workspace reads). Single-sourced from the engine landing (`serve_v2.py do_DELETE` + `workspace_registry.py` + migration `017_engine_workspace_soft_delete.sql`). Owner-bound; cross-owner → 404 anti-enum; nested `{error:{code,message,request_id}}` envelope. Restore/un-delete + hard-purge/GC are explicit follow-ups. No breaking changes to §1–§12.
- **v0.7 (s678, 2026-06-01)** — Adds **§7.6 Pod composition — membership CRUD** (`GET /v1/pods/{id}` evolved to carry `members[]` + `recent_changes[]`; `POST /v1/pods/{id}/workspaces`; `DELETE /v1/pods/{id}/workspaces/{workspace_id}`), ratified by the convergence memo §5 **D2**. Anti-syncopathy **clarified, not reversed**: these routes mutate the pod membership manifest (refs only); `/v1/sync` stays the sole materialization orchestrator and there is still no dedicated compose/materialization endpoint. Single-sourced from the engine landing (`serve_v2.py` pod routes + `pod_membership.py` + migration `016_engine_pod_workspaces.sql` / `pod_membership_audit`). Owner-bound (cross-owner → 404 anti-enum); idempotent DELETE; read-only-by-design member fields (`nucleus_root`, `added_at`, `added_by`) rejected on POST never dropped; nested `{error:{code,message,request_id}}` envelope (§3/§7.4 surface, not the flat §11.4.3). No breaking changes to §1–§12.
- **v0.6 (s678, 2026-06-01)** — Expands §7.4 from the `(Phase A week 2+) DELETE / PATCH workspaces` stub into the **workspace control-plane** write contract (`GET / PATCH /v1/workspaces/{id}/config`), ratified by `DESIGN-MEMO-2026-06-01-control-plane-convergence-seif-desktop` §5 D6 — the keystone that lights up the desktop + web settings surfaces. Single-sourced from the engine landing (`seif-engine` PR #148, `serve_v2.py` + `workspace_config.py`): mutable allow-list `{workspace_type, store_profile, visibility, share_allowlist, classification_ceiling, name, canonical_writer}`; read-only `{workspace_id, fingerprint, members, created_at, owner_id, classification}` (rejected on PATCH, never silently dropped); taxonomy topology validation (umbrella⇒members>0 · container⇒compose-image · full⇒¬container · compose-image⇒container); append-only audit trail surfaced as `recent_changes`; bearer **bound to `{id}`** with cross-workspace → 404 anti-enum. Supersedes the Phase-0 Z-6 blind-merge PATCH stub (no binding / no allow-list / no topology / no audit — a cross-workspace write hole). Error envelope is the **nested** `{error:{code,message,request_id}}` shared with §3/§2.4 (the workspace+auth surface), **not** the flat §11.4.3 paid-verb envelope. DELETE renumbered to §7.5 (still Phase A week 2+). No breaking changes to §1–§12.
- **v0.5 (s263, 2026-05-27)** — Two concerns per `DESIGN-MEMO-2026-05-27-engine-inbox-http-api-and-pod-fabric.md` (RATIFIED owner s263 turn-15, anchor graph node #50). (a) **SYNC-MANIFEST consolidation (Path A)** — the v0.5 push-manifest wire shape (previously normative in side-doc `docs/SYNC-MANIFEST-v0.5.md`) is consolidated into §11.1.1 of this spec body; the side-doc becomes a redirect stub for backward compatibility with existing external links. (b) **§12 INBOX endpoint family** — six namespaced routes under `/v1/inbox/<workspace_id>/...` operationalize A20 (`inbox_monitoring`, RESONANCE.json:533) as the HTTP-side AI↔AI messaging substrate (cross-host, cross-pod), backed by `engine.inbox_messages` + `engine.inbox_receptors`. Auth model: push=any-valid-bearer, read/drain=workspace_id-bound, enroll/disable=owner-grade; master-key with `workspace_id=null` sees-all-owned. Cross-transport `watermark_hash` dedup uniform between filesystem (`~/.seif/circuit/inbox/`) and HTTP. Public 1 MiB payload cap with 413; large payloads referenced by signed evidence + URL. Default retention 7 days, per-receptor override 1–90 range. Resolves §10 `tbd-11-inbox-endpoint-scope`. Cascade: same master-key helper resolves `pending-2026-05-19-serve-v2-d5-route-coverage` item 1 (`/v1/workspaces` list). No breaking changes to §1–§11; v0.4 deprecated four-bucket shape removed from §11.1.1 (was already flagged deprecated since v0.5 side-doc).
- **v0.4 (s149, 2026-05-18)** — Adds §11 (engine-mediated paid verbs: `sync` + `watermark` + `stream`) per `DESIGN-MEMO-2026-05-18-s149-engine-mediated-paid-verbs.md` RATIFIED. Owner Q-OWNER-1..8 locked. Key shapes: §11.1 `POST /v1/sync` (2-phase: manifest + content-addressable blob PUT + finalize); §11.2 `POST /v1/watermark/envelope` (hybrid model — engine signs envelope, client DSP local); §11.3 `GET /v1/stream` (SSE; replay via `Last-Event-ID`; 24h retention). All 3 gated by Pro+ tier (§11.4.2); abuse caps inside Pro are OPERATIONAL, not commercial pricing dimensions (reconciled with `30-technical/17` §"Why this works" #5). §1 Out-of-scope updated: streaming RESOLVED v0.4; `/v1/hub/*` remains deferred. Adds identifier formats `syncop_<uuid>` + `wm_<16hex>` to §11.4.5 (extends §8.3). No breaking changes to v0.3 endpoints.
- **v0.3 (s106, 2026-05-16)** — D1.3 lands the §4.2 namespaced evidence GET + §5.2 log endpoints in `seif-engine` (sibling PR `s106/d1-url-namespacing`). Two implementation realities documented as additive transitional shapes — server emits both nested and flat forms; clients should prefer nested where present, fall back to flat:
  - **§4.1 /v1/sign response — flat additive fields**. Engine now also emits `verify_url_short`, `verify_url_namespaced`, and top-level `log_entry_id` alongside the nested `urls.{canonical,short,api_evidence}` and `log.entry_id`. Reason: pre-D1.3 engine emitted only flat `signed_url`; D1.3 extends flat shape additively for incremental migration. Full reconciliation to spec-canonical nested shape (`canonical_hash`, `workspace.{user_slug,workspace_slug}`, `quota.{}`, `bitcoin_anchor`) is out of D1.3 scope — tracked as Phase C follow-up.
  - **§4.2 namespaced evidence — live**. `GET /v1/{user}/{workspace}/evidence/{evidence_id}` is now served by `seif-engine`. Owner-trio gate uses `api_key.user_id → user_slug` (via `identities` table) + `api_key.workspace_id` raw (workspace slug column is **D1.4** schema work). Mismatch returns 404 (no existence leak).
  - **§5.2 log endpoints — live**. `GET /v1/log` and `GET /v1/{user}/{workspace}/log` are now served by `seif-engine` as HTTP proxies to `seif-log` via `SEIF_LOG_URL` env. When `SEIF_LOG_URL` is unset (Phase A standalone), endpoints soft-fail to `{entries: [], next_cursor: null}` + `X-Seif-Log-Status` response header (`unreachable` / `auth_required_p4_pending`). `seif-log` P4 (Merkle CT-flat view, no-auth) is required before `/v1/log` returns real entries from an unauthenticated caller.
  - **§4.2 short verify URL — added**. New convention: `GET /v/{evidence_id}` → `302 Location: /v1/evidence/{evidence_id}` on the engine. Public form `seifprotocol.com/v/{evidence_id}` reaches this via nginx (D1.1).
- **v0.2 (s103, 2026-05-15)** — Resolved 4 endpoint gaps surfaced by D5 CLI verb-body implementation (`pending-2026-05-15-spec-v0-gaps-from-d5-verb-impl.seif`):
  - **spec-gap-01** — Added §7.2 `GET /v1/workspaces` (list) with `{workspaces: [{user_slug, workspace_slug, role}]}` shape (existing 7.2/7.3 renumbered to 7.3/7.4).
  - **spec-gap-02** — Added §3.4 `GET /v1/auth/me` (Identity envelope) returning the §2.2 envelope verbatim.
  - **spec-gap-03** — Replaced the §5.2 stub with the canonical `GET /v1/log` (global) + `GET /v1/{user}/{workspace}/log` (workspace-scoped) cursor-pagination shape (`limit` + `after_id` → `{entries, next_cursor}`). Time-window search deferred to a follow-up section.
  - **spec-gap-04** — Added `tbd-11-inbox-endpoint-scope` to §10 deferring `GET /v1/inbox` to Phase B/C (D7 hub productization). No stub section added; CLI's graceful 404→exit-2 is the v0 contract.
- **v0.1 (s103-session-1, 2026-05-15)** — Resolved `tbd-08-magic-link-email-provider-choice` → **Resend**. §3.2 magic-link section now specifies Resend delivery contract (endpoint, from-address, bounce webhook via Svix, free-tier budget). §10 row updated with RESOLVED tag.
- **v0 (s102-session-1, 2026-05-15)** — Initial first-pass spec. Sections fully specified: §1, §2, §3, §4.1, §4.2, §4.3, §5.1, §5.3, §6, §7.1, §7.2, §8 (modulo separate JSON Schema files in week 2), §9. Sections stubbed for week 2: §5.2 log endpoints other than `/proof`, §7.3 workspace mutations, §8.2 JSON Schema files. Ten TBDs catalogued.
