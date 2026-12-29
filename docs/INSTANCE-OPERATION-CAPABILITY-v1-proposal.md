# Instance operation capability — additive candidate (B2)

**Status: additive contract candidate (pending owner formal ratification in the single release script).** Mirrors `workspace-file-capability-v1` (`workspace.file.write`) for instance lifecycle mutations executed by the Editor (`materialize`, `render-compose`).

## Purpose and authority

Define a live, one-use Engine decision cycle (`decide -> consume -> effect -> receipt`) for a user-session-authenticated instance lifecycle operation scoped to a SEIF workspace. This contract grants no capability by itself. Missing, revoked, expired, mismatched, or unavailable authority fails closed (`DENY`).

The Engine authenticates the user Bearer session itself and never trusts caller-supplied principal IDs, roles, or filesystem paths. The Editor holds the user's Engine Bearer token strictly in server memory tied to the Editor operator session, discards it on logout or restart, and never logs, stores, or returns it to the client.

## Capability and operations

The capability is `instance.lifecycle.operate`. A grant binds the canonical user principal, workspace, exact `instance` target, and a non-empty subset of `materialize` and `render-compose`.

Membership roles alone do not imply `instance.lifecycle.operate`. Room grants, file grants, and instance operation grants remain separate permissions.

## `plan_digest` definition

`plan_digest` binds the authorization to the exact read-only plan (`seif.editor.instance-op-plan.v1`) shown to and confirmed by the operator:

- Computed as `"sha256:" + sha256(canonical_json(plan_without_digest)).hexdigest()`, where `canonical_json` is UTF-8 JSON with sorted keys and compact separators (`sort_keys=True, separators=(",", ":")`, mirroring `server/instance_op_plan.py`).
- Any change to the plan (instance status, files to replace/modify, template metadata) produces a different `plan_digest` and requires a new decision.

## Decision, consume, and receipt cycle

1. **Request (`seif.instance.operation-decision-request.v1`):** closed payload carrying `request_id`, `workspace_id`, `target` (`{"type": "instance", "id": ...}`), `operation`, and `plan_digest` (`sha256:<64 hex>`). It never carries principal IDs, filesystem paths, roles, or capability tokens.
2. **Decision (`seif.instance.operation-decision.v1`):** persisted by Engine with a unique `decision_id` and unique `(principal_id, request_id)` constraint (the same `request_id` cannot issue multiple decisions), `one_use: true`, `evaluated_at`, and uniform `denial_code` (`null` on `ALLOW`, `"NOT_AUTHORIZED"` on `DENY`). Never exposes `grant_id` or which internal check failed.
3. **Consume (`seif.instance.operation-decision-consume.v1` / `seif.instance.operation-decision-consume-result.v1`):** atomic compare-and-set (`issued -> consumed`) inside a single Engine transaction that reloads the stored decision, verifies its binding digest, and rechecks live session status/expiry, active workspace membership, grant scope/revocation, and grant expiry (exclusive: `now >= expires_at` denies). The atomic consume commit is the authorization point for one in-flight effect. A consumed decision is spent even if the subsequent effect fails; retrying requires a new request and decision.
4. **Receipt (`seif.instance.operation-receipt.v1`):** submitted by the Editor after the effect finishes, accepted by Engine only for a `consumed` decision with matching `decision_id`, `request_id`, `principal_id`, `workspace_id`, `target`, `operation`, and `plan_digest`, and `completed_at >= evaluated_at`. `effect_status: "succeeded"` requires a `sha256:` `result_digest`; `effect_status: "failed"` requires `result_digest: null`. At most one receipt is persisted per `decision_id`. A denied decision produces no receipt.

## Normative conformance expectations

Implementations MUST cover:

- exact `ALLOW` for both `materialize` and `render-compose` (including one instant before the exclusive expiry boundary);
- `DENY` with zero side effects for missing grant, wrong capability grant (e.g., `workspace.file.write`), revoked grant, foreign workspace, foreign instance target, operation outside grant scope, principal mismatch, `now < issued_at`, `now >= expires_at` (exclusive), revoked session, expired session, inactive membership, and unavailable authority;
- unique `request_id` enforcement (no duplicate decisions issued for one request);
- atomic one-use consume across independent connections, process reopen, and concurrent consumers;
- live recheck of session, grant, and membership inside the consume transaction;
- consumed decision never restored when the subsequent effect fails;
- receipt rejected when unconsumed, duplicated, backdated (`completed_at < evaluated_at`), or mismatched on any bound field (`decision_id`, `request_id`, `principal_id`, `workspace_id`, `target`, `operation`, `plan_digest`).

Until Engine implements this family and a live grant authorizes the exact operation, Editor instance lifecycle operations remain on B1 (`RECEIPTED_LOCAL`, `authority: "operator-session"`, `basis: "editor-local"`).
