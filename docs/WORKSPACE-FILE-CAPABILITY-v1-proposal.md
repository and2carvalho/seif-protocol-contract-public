# Workspace file capability — acceptance candidate

**Status: acceptance candidate; Engine implementation is pending.** Consumers
must deny file mutations until an Engine decision authorizes the exact operation.
`resolve_access` continues to establish workspace membership and classification
access; its role value does not imply `workspace.file.write`.

## Purpose and authority

Define an explicit live Engine decision for a user-session-authenticated file
operation against a project or simulation rooted in a SEIF workspace. This
contract grants no capability by itself. The grant is separate owner-approved
policy; missing, revoked, expired, or unavailable authority denies.

The Editor derives the target root from its database and enforces relative-path
validation, symlink confinement, text/size limits, revision checks, and exclusion
of governed files. The Engine authenticates the bearer session itself and never
trusts caller-supplied principal IDs or filesystem roots.

## Capability and operations

The sole write capability is `workspace.file.write`. A grant binds the canonical
principal, workspace, exact project or simulation target, and a non-empty subset
of `create`, `update`, and `delete`. The decision request names one operation.
`list` and `read` continue through `resolve_access`; this capability does not
authorize them.

`read`, `contribute`, `maintain`, and `admin` membership roles alone are not
sufficient. A deployment without an explicit applicable grant denies the
operation. Room grants and file grants remain separate permissions.

## Grant lifecycle

A grant is immutable evidence of issued permission, not evidence that permission
remains current. Before every decision, Engine reads the grant, revocation,
session, and membership state from the current authority source. The session must
be active, belong to the Engine-derived principal, and satisfy
`evaluated_at < session.expires_at`; session revocation and expiry are checked
separately from grant revocation. Revocation takes effect on the next request. A
stale cache, unavailable authority, missing grant, expired/revoked/mismatched
session, or membership denial fails closed.

Every grant has an RFC 3339 timestamp `issued_at` and `expires_at` with an
explicit timezone and seconds from `00` to `59` (leap seconds are outside this
contract profile); expiry is exclusive and Engine denies when
`evaluated_at >= expires_at`. The grant is scoped to one
workspace and one exact target. It contains no root path and cannot expand to a
sibling project or simulation.

## Decision request and path binding

The authenticated Engine endpoint receives a closed
`seif.workspace.file-decision-request.v1` request with workspace ID, target type and ID, operation,
workspace-relative path, and revision where required. For `update` and `delete`,
`expected_revision` is required; for `create`, it is omitted. The request does
not include principal ID, root path, role, or a reusable capability token.

The path is UTF-8 with `/` separators. Engine rejects absolute paths, empty
segments, `.`, `..`, NUL, and backslash, then binds the canonical relative path
digest in its decision. Editor separately resolves the path under the authorized
target and rejects symlink traversal or escape from that target.

A changed workspace, target, operation, path, or revision requires a new
synchronous decision. Each request has a unique `request_id`. Each Engine
decision ID identifies the exact stored request, principal, session, grant,
workspace, target, operation, path digest, revision, outcome, evaluation time,
and expiry. The Editor matches its retained request to the complete decision
before consume, including request ID, path digest, target, operation, and
revision. Before an effect, the Editor sends the decision ID to the
Engine's authenticated consume operation. The Engine checks the live session and
grant again, then atomically changes that decision from `issued` to `consumed` in
the shared durable authority store. The state transition uses a unique decision
ID and compare-and-set/transaction semantics, so concurrent Editor instances
cannot both consume it and process restarts cannot restore it to `issued`.
Missing, mismatched, expired, revoked, already-consumed, or unavailable
decisions return DENY. Consumption reloads the stored decision, compares its
complete binding and request ID, and rechecks live session status/expiry,
membership, grant scope/revocation, and grant expiry in that transaction. The
atomic consume commit is the authorization point for one in-flight effect.
A grant revoked before that commit denies; a revocation after the commit applies
to subsequent decisions and does not retroactively cancel the consumed effect.
The Editor starts the filesystem effect immediately after the successful consume
response, without queueing or deferring it. The decision is spent once consumed
even if the later filesystem effect fails; the Editor must request a new decision
before retrying.
The Editor performs a filesystem effect only after an exact ALLOW from both the
decision and consume responses. A denied decision has no filesystem side effect. The Editor
reports a closed `seif.workspace.file-write-receipt.v1` to the authority audit
path after the effect. The authority accepts a receipt only for a consumed
decision, checks every shared binding field against that stored decision, and
persists at most one receipt per decision ID. A receipt with an unrelated
request, principal, target, operation, revision, or path digest is rejected.
The receipt binds the request ID and decision ID, principal, workspace,
target, operation, path digest, completion time, and resulting revision. For
`update` and `delete` it also repeats the expected pre-state revision; `create`
and `update` carry the resulting file revision, while `delete` carries null.
The receipt records an effect and never authorizes another operation. A denied
decision produces no write receipt.

## Decision response and errors

A closed `seif.workspace.file-decision.v1` response contains request ID, decision ID,
capability, outcome, Engine-derived principal, workspace, target, operation,
path digest, expected revision when present, evaluation time, one-use flag, and a uniform
public denial code. An allow is bounded by the session and grant expiry and
request completion. A denial does not expose the grant ID or which check failed.
The authenticated consume operation accepts a closed
`seif.workspace.file-decision-consume.v1` request containing only the decision
ID and returns a closed `seif.workspace.file-decision-consume-result.v1` response with
the decision ID, outcome, consume time, and uniform denial code. It is a
stateful compare-and-set, not a stateless response projection.

Missing/invalid/non-user identity, foreign workspace or target, absent
capability, operation/path outside grant scope, classification denial, stale or
replayed decision, grant or session revocation/expiry, and unavailable authority all deny without
revealing workspace contents. Audit binds request ID, decision ID, principal,
workspace, target, operation, path digest, revision, outcome, and timestamp. It
never stores bearer tokens or file contents.

## Normative vector expectations

The schema and vectors in `docs/schemas/workspace-file-capability-v1.schema.json`
and `docs/vectors/workspace-file-capability-v1.json` define closed grant/request/
decision/consume/receipt shapes and the conformance matrix. Implementations MUST cover exact
allow, role-only denial, foreign workspace and target denial, wrong operation,
missing/revoked grant, expiry at the exclusive boundary, revoked/expired session,
unavailable authority, invalid path, stale revision, and one-use replay denial.
The reference consume ledger uses a durable unique decision-ID constraint and
an atomic transaction; conformance tests cover duplicate use across independent
connections, concurrent consumers, and process reopen. Every denial has no
filesystem side effect. These vectors test contract semantics; Engine and Editor
integration tests must also use the real Engine decision and Editor file
producer/consumer paths.

Until Engine implements this contract and a current grant authorizes the exact
operation, file writes remain denied.
