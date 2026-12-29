# Signature encoding reconciliation — `_b64` doc drift vs `hex` impl (§4.1/§4.2/§5.1)

> **Status:** findings + recommendation. **Gated** — no spec section edited yet; the
> §4.1/§4.2 doc-flip and the note/changelog correction await owner go (this touches the
> cross-language signing-bridge docs).
> **Session:** s689 (orchestrator handoff, expected_action #2). **Date:** 2026-06-01.

## Why this exists

`protocol-spec-v0.md` carries a known, deliberately-deferred drift: three response
schemas document the `signature` field as `<ed25519_sig_b64>` (base64), while the
reconciliation note (L519) + changelog (L1576, v0.12) assert the **implementation uses
hex** and flags §4.1/§4.2/**§5** as "pre-existing doc drift … flagged for separate
reconciliation (a cross-consumer impact pass), **not** changed here."

The s689 seed (`what_NOT_to_do`) forbids flipping the shape on assumption. This is that
cross-consumer impact pass — ground-truth probed across every consumer of the `signature`
field, each claim backed by `file:line` from real code/fixtures.

## Headline finding (corrects the existing note)

The note (L519) is **partly wrong**: it groups §5 with §4 as "all hex drift." Ground truth:

- **§4.1 / §4.2** carry the **evidence signature** (Ed25519 over the artifact's canonical
  hash, signer = engine or workspace key). Impl = **HEX** everywhere → the `_b64` docs are
  **wrong**.
- **§5.1** carries a **different** signature — `signed_tree_head.signature` (Ed25519 over
  the Merkle tree head, signer = the **log's** key). Impl = **BASE64** → the `_b64` doc is
  **correct**.

They are distinct objects, signed by distinct keys, for distinct purposes — so they
legitimately differ in encoding. A blind "flip §4.1/§4.2/§5 → hex" per the note would
have **broken** the §5.1 contract (made the docs disagree with the live base64 impl).

## Per-occurrence ground truth

The contract has exactly three `_b64` signature occurrences:

| Spec | Line | Object | Producer | Impl encoding | Evidence (`file:line`) |
|---|---|---|---|---|---|
| §4.1 | 383 | evidence `signature` (POST /v1/sign) | seif-engine | **HEX** | `seif-engine/.../provenance/evidence_store.py:217` `signature_hex = sig_bytes.hex()`; returned at `:263` |
| §4.2 | 439 | evidence `signature` (GET evidence) | seif-engine | **HEX** | same frame persisted/returned; verify decodes `bytes.fromhex(sig_hex)` at `evidence_store.py:344` |
| §5.1 | 542 | `signed_tree_head.signature` | seif-log | **BASE64** | `seif-log/api/log_signing.py:162` `base64.b64encode(sig).decode("ascii")`; model `seif-log/api/models.py:151` `signature: str  # base64` |

### Cross-consumer confirmation (evidence signature = hex)

- **seif-engine** sign + verify: hex (`evidence_store.py:217` encode, `:344` decode);
  pubkey base64 (`engine_key.py:82` encode, `evidence_store.py:342` decode).
- **seif-cli** Go `Frame`: hex (`internal/protocol/ed25519.go:37` `hex.EncodeToString(sig)`,
  `:75` `hex.DecodeString`); `signature_public_key` base64 (`ed25519.go:51`).
- **golden corpus** (`seif-protocol-contract/tests/fixtures/golden/fixtures/*.json`):
  every `signature` is 128 lowercase-hex chars; loader enforces it
  (`seif-cli/internal/protocol/golden_loader.go:126` "signature must be 128 hex chars");
  consumer schema `seif-cli/tests/golden/README.md:95` (`signature | hex (128 chars)`).
- **public verifier**: server-side only, no client-side crypto; decodes via
  `bytes.fromhex` (`evidence_store.py:344`, reached from `serve_v2.py` GET /v1/evidence).
  Pubkey base64.

### §5.1 confirmation (STH signature = base64)

- `seif-log/api/log_signing.py:150-162` — docstring "`signature` (base64 of the raw 64-byte
  Ed25519 signature)"; `base64.b64encode(sig)`.
- `seif-log/api/models.py:144-151` — `SignedTreeHead` docstring + `signature: str  # base64`.
- tests decode base64: `seif-log/api/tests/test_log_signing.py:94` `base64.b64decode(sth["signature"])`;
  `test_log_sth.py:74` asserts `len(base64.b64decode(...)) == 64`.

## Recommendation (doc-only; zero consumer breakage)

1. **Flip §4.1 (L383) and §4.2 (L439):** `<ed25519_sig_b64>` → `<ed25519_sig_hex>`.
   Pure doc correction — engine, CLI, golden corpus, and verifier are all already hex.
   No code changes anywhere.
2. **Leave §5.1 (L542) as `<ed25519_sig_b64>`** — it is correct (STH signature is base64).
3. **Correct the reconciliation note (L519) + changelog (L1576):** re-scope the drift to
   **§4.1/§4.2 only**, and add an explicit line that **§5.1's `signed_tree_head.signature`
   is base64 by design** (different signature, the log's key) — so a future reader does not
   re-attempt a §5 flip.
4. Bump contract version per `docs/reference/versioning.md` when the flip lands.

No code in any consumer changes. The only risk is documentation accuracy, which this
correction improves. The dangerous path was the assumed blanket flip — this analysis
removes that risk.
