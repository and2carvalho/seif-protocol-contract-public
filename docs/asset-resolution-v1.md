# SEIF asset resolution v1

`POST /v1/assets/resolve` is the Engine decision operation for a canonical
`seif-asset://{workspace}/{asset}` reference. Its wire shapes are
[`SEIF-ASSET-RESOLUTION-REQUEST-v1.json`](schemas/SEIF-ASSET-RESOLUTION-REQUEST-v1.json)
and [`SEIF-ASSET-RESOLUTION-v1.json`](schemas/SEIF-ASSET-RESOLUTION-v1.json).

The request contains only the canonical reference and the complete scope:
`workspace_id`, `project_id`, `simulation_id`, `team_id`, `agent_id`, and
`session_id`. All six values are required and compared exactly. The workspace
in the URI must equal `scope.workspace_id`. The caller cannot provide a
principal, grant, decision, or asset bytes.

The Engine derives the principal and session from the authenticated user
session. It durably records an ALLOW or DENY decision against the exact asset,
scope, capability `asset.resolve`, and current grant. Re-evaluation after grant
revocation must create or return a DENY decision. A deny has no asset bytes or
source locators. Raw UUIDs are internal Engine identifiers; evidence and
cross-artifact projections use family-scoped references.

An ALLOW response may contain the resolved asset only after a current exact
scope grant is verified. If the asset does not exist, `revision` and
`capture_digest` are `null`; the Engine does not invent digest values for a
missing resource. Otherwise `revision` is the immutable asset version digest,
`capture_digest` is the capture record digest, and `content_sha256` hashes the
returned UTF-8 bytes; these coordinates are distinct. The Engine bounds content
to 64 KiB and checks the bytes before returning them. `decision_id` correlates
the authorization event to the request and AuthMe identity/session evidence.
The consumer must independently verify that correlation before treating the
response as live or creating a `ContextRecovery`.

Conformance must exercise an exact allow, wrong reference and wrong scope,
missing grant, post-revocation deny, absent asset, tampered content metadata,
and a deny response with no disclosed bytes or locators. A live trace must use
an authenticated Engine session and durable Engine decision records; fixtures
alone do not establish authority.
