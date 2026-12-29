# SEIF Membership Resolver — v1 contract (`resolve_access` + membership schema)

> **Status:** FROZEN v1 (owner-ratified 2026-06-04, session s810).
> **Anchor memo:** `DESIGN-MEMO-2026-06-04-workspace-membership-roles-dual-layer.md` (RATIFIED 2026-06-04) §3, §5, §6 — debate-derived (V1–V6, 2 rounds, 4 AIs).
> **Backing decision:** `.seif/modules/decisions/decision-2026-06-04-workspace-membership-roles-dual-layer.seif`.
> **Consumers:** `seif-engine` (schema migration + `auth/workspace_roles.py`), `seif-web` / `seif-desktop` (Access/grants surfaces, Exposure Manifest UX), retrieval gate v1 (`seif.retrieve-chunks`).
> **Constrained by:** INV-CLASSIFICATION-VISIBILITY · INV-SINGLE-SOURCE-OF-TRUTH · INV-AGENT-CEILING (candidate invariant, memo §6).
> **Stability promise (v0.x repo-wide):** pin to commit SHA, as with the rest of this contract repo.

## 1. Function contract (engine `auth/workspace_roles.py`, beside `scope.py`)

```python
@dataclass(frozen=True)
class AccessDecision:
    allowed: bool
    effective_role: Role | None        # None when denied
    effective_ceiling: Classification | None  # None when denied

def resolve_access(
    principal_id: str,
    principal_type: PrincipalType,      # 'user' | 'ai_agent' | 'team'
    workspace_id: str,                  # TEXT id ws_<uuid>
    requested_classification: Classification,  # 'PUBLIC' | 'INTERNAL' | 'CONFIDENTIAL'
    *,
    pod_id: str | None = None,          # set when access flows through a pod composition
    via_federation: bool = False,       # export_grant path joins the MIN-chain
) -> AccessDecision
```

### Semantics (normative; memo §3.3 verbatim where quoted)

1. **Owner short-circuit (gate-v0 preservation):** `principal == workspace.owner_id` → `(True, 'admin', workspace_ceiling)` BEFORE any grant lookup. Gate v0 → v1 is additive; pre-membership behavior is byte-preserved.
2. **effective_ceiling = MIN(** SEIF_MAX_CLASSIFICATION env ceiling, export_grant ceiling [iff via_federation], workspace_grant ceiling, pod_grant ceiling [iff pod_id], team/org ceiling [v1.1], delegating-human CURRENT session clearance [iff principal_type='ai_agent'] **)** — absent grants contribute nothing to the MIN (they are not implicit CONFIDENTIAL).
3. **effective_role = MOST-SPECIFIC** grant present: `workspace_grant > pod_grant > team_grant > org_base`. The role axis is INDEPENDENT of the ceiling axis (V2 — orthogonal).
4. **Deny-by-default / deny-by-empty:** no applicable grant → `AccessDecision(False, None, None)`. Callers MUST translate deny into EMPTY results on content surfaces (no existence leak) — never into a distinguishable 403/404. (INV-CLASSIFICATION-VISIBILITY)
5. **allowed** = (an effective_role exists) AND (requested_classification ≤ effective_ceiling).
6. **INV-AGENT-CEILING:** for `principal_type='ai_agent'`, the delegating human's CURRENT session clearance ALWAYS participates in the MIN. No delegation row, no live session → deny. Revoking the human session transitively revokes the agent. Enforced HERE, never in client code.
7. **Determinism:** pure function of (args × grant tables × session state); no caching with TTL beyond the session in v1.

### Truth table (normative test fixture — implementations MUST encode 1:1)

| # | Case | allowed | effective_role |
|---|---|---|---|
| T1 | owner, any classification ≤ workspace ceiling | True | admin |
| T2 | no grants, any request | False (EMPTY) | — |
| T3 | ws_grant(contribute, INTERNAL), request INTERNAL | True | contribute |
| T4 | ws_grant(contribute, INTERNAL), request CONFIDENTIAL | False (EMPTY) | — |
| T5 | ws_grant(admin, PUBLIC), request INTERNAL | False — *admin who may not read* (V2) | — |
| T6 | ws_grant(read, CONFIDENTIAL), request CONFIDENTIAL | True — *auditor case* (V2) | read |
| T7 | pod_grant(maintain) + ws_grant(read), via pod | True iff request ≤ MIN(both ceilings) | read (most-specific wins) |
| T8 | ai_agent with ws_grant(contribute, CONFIDENTIAL), human session INTERNAL, request CONFIDENTIAL | False (EMPTY) — INV-AGENT-CEILING | — |
| T9 | ai_agent, human session revoked | False (EMPTY) | — |
| T10 | via_federation, export_grant PUBLIC, ws_grant INTERNAL, request INTERNAL | False (EMPTY) — MIN includes export | — |

## 2. Membership schema (engine `db/init/` — v1 only)

> **Landed:** `seif-engine/db/init/027_engine_membership.sql` (PR #176, merged 2026-06-04). The DDL below mirrors the landed migration — **reconciled 2026-06-04 (owner-ratified)**: `workspace_id` is `TEXT` (engine reality: `engine.workspaces.workspace_id TEXT PRIMARY KEY`, 001:118 — same convention as `export_grants`/`pod_workspaces`); `pod_id` is `UUID` (FK `engine.pods(id)`); FKs cascade on delete. The original draft wrote `workspace_id UUID` — that was wrong; referential integrity wins over the contract literal.
> **Numbering note:** the anchor memo said "schema 025", written before 025/026 landed; the implementing migration took 027.

```sql
CREATE TABLE IF NOT EXISTS engine.principals (
    principal_id  UUID PRIMARY KEY,
    type          TEXT NOT NULL CHECK (type IN ('user','ai_agent','team')),
    identity_ref  TEXT NOT NULL,           -- ref into identities/engine.users
    created_at    TIMESTAMPTZ NOT NULL DEFAULT now()
);
CREATE TABLE IF NOT EXISTS engine.workspace_grants (
    workspace_id           TEXT NOT NULL REFERENCES engine.workspaces(workspace_id) ON DELETE CASCADE,
    principal_id           UUID NOT NULL REFERENCES engine.principals(principal_id) ON DELETE CASCADE,
    role                   TEXT NOT NULL CHECK (role IN ('read','contribute','maintain','admin')),
    classification_ceiling TEXT NOT NULL CHECK (classification_ceiling IN ('PUBLIC','INTERNAL','CONFIDENTIAL')),
    added_by               UUID NOT NULL,
    added_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (workspace_id, principal_id)
);
CREATE TABLE IF NOT EXISTS engine.pod_grants (
    pod_id                 UUID NOT NULL REFERENCES engine.pods(id) ON DELETE CASCADE,
    principal_id           UUID NOT NULL REFERENCES engine.principals(principal_id) ON DELETE CASCADE,
    role                   TEXT NOT NULL CHECK (role IN ('read','contribute','maintain','admin')),
    classification_ceiling TEXT NOT NULL CHECK (classification_ceiling IN ('PUBLIC','INTERNAL','CONFIDENTIAL')),
    added_by               UUID NOT NULL,
    added_at               TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (pod_id, principal_id)
);
CREATE TABLE IF NOT EXISTS engine.agent_delegations (
    agent_principal_id UUID NOT NULL REFERENCES engine.principals(principal_id) ON DELETE CASCADE,
    human_principal_id UUID NOT NULL REFERENCES engine.principals(principal_id) ON DELETE CASCADE,
    ceiling_override   TEXT     CHECK (ceiling_override IN ('PUBLIC','INTERNAL','CONFIDENTIAL')),
    created_at         TIMESTAMPTZ NOT NULL DEFAULT now(),
    PRIMARY KEY (agent_principal_id, human_principal_id)
);
```

Per-target tables (V5; revisit-trigger: >3 target types). `pod_workspaces.role` free label is SUPERSEDED, not duplicated (migration disposition = memo §10.2, owner decision pending — default proposal: map known labels to pod_grants defaults at migration, drop the column one release later). v1.1 (`orgs`, `teams`, `team_members`) is an additive grantee-resolution layer; zero grant-table rework.

## 3. Surfaces (what each consumer may rely on)

### 3.1 Engine internal
`resolve_access` is the ONLY permission source (INV-SINGLE-SOURCE-OF-TRUTH); CLI/local views are advisory. Retrieval gate v1 swaps its ownership check for `resolve_access` at ONE call site (the shared gate function mandated by the `engine-mcp-retrieve-chunks` brief).

### 3.2 HTTP API v1 (shapes normative, paths indicative)
- `GET  /v1/workspaces/{ws}/grants` → `{"grants": [{"principal": {"id","type","display"}, "role", "classification_ceiling", "added_by", "added_at"}]}` — requires effective_role ≥ maintain; deny → 404 anti-enum (same class as today's ownership 404).
- `POST /v1/workspaces/{ws}/grants` `{principal_id, role, classification_ceiling}` — requires admin.
- `DELETE /v1/workspaces/{ws}/grants/{principal_id}` — requires admin.
- **Pod join (Exposure Manifest, V4):** `POST /v1/pods/{pod}/workspaces` creates the join `state=PENDING` and returns `{"manifest": [{"principal", "role", "effective_ceiling"}]}` (ceilings pre-MINed for display); `POST /v1/pods/{pod}/workspaces/{ws}/commit` (workspace-owner acknowledgment) activates grants. Until commit, the resolver sees NOTHING — staged joins grant zero access.
- Error contract: deny on CONTENT = empty result; deny on GOVERNANCE surfaces = 404 anti-enum. Never a 403 that confirms existence.

### 3.3 Frontend semantic contract (seif-web / seif-desktop)
- Role vocabulary (UI labels): `read < contribute < maintain < admin` — final per memo §3.2 unless owner overrides in §10.1. The per-verb capability matrix is NOT yet frozen — UI must not hardcode verb→role assumptions beyond: grants visible at maintain+, grants editable at admin.
- Clearance badge: always display the effective ceiling (MIN-result), never the raw grant value alone — matches the Exposure Manifest display rule.
- `session.user.role` (billing tier) must be renamed/namespaced in UI before any Access surface lands (vocabulary collision).
- `ai_agent` principals render first-class (V6) with their delegating human visible (provenance chain).

## 4. Explicitly out of scope (open per memo §10)
1. Per-verb capability matrix (§10.1) — blocks frontend grant-detail copy only.
2. `pod_workspaces.role` migration disposition (§10.2) — default proposal in §2.
3. Org/billing interplay (§10.3) · CLI interactive join flow (§10.4) · INV-AGENT-CEILING kernel promotion (§10.5).
