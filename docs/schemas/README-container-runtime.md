# Container Runtime JSON schemas (plain JSON, not envelope)

Umbrella-root config siblings of `workspace.seif.json`. Validated by
`seif_protocol_contract.container_runtime_v1` and mirrored in Go (`seif-cli/internal/workspace/`).

| Protocol | File | Schema |
|----------|------|--------|
| SEIF-WORKSPACE-CONFIG-v1 | `workspace-config.json` | [SEIF-WORKSPACE-CONFIG-v1.json](./SEIF-WORKSPACE-CONFIG-v1.json) |
| SEIF-ORCHESTRATION-v1 | `orchestration.json` | [SEIF-ORCHESTRATION-v1.json](./SEIF-ORCHESTRATION-v1.json) |
| SEIF-WORKSPACE-PROFILE-v1 | `profiles/*.json` | [SEIF-WORKSPACE-PROFILE-v1.json](./SEIF-WORKSPACE-PROFILE-v1.json) |

In `SEIF-WORKSPACE-CONFIG-v1`, `routines.composition` is optional and, when
present, is a relative path from the umbrella root. Absolute paths, parent
traversal, control characters and path segments ending in spaces or dots are
rejected. Both `/` and `\\` separators are accepted; POSIX absolute, UNC and
drive-prefixed paths are rejected. Empty segments and `.` segments are rejected,
so repeated separators and `./x` are not accepted.

The local `workspace_id` identifies the `.seif` store. The separate
`engine_workspace_id` field in `workspace.seif.json` points to the Engine
workspace. The Engine's owner-signed tenant binding binds that Engine ID to a
tenant; the local ID and Engine ID are not interchangeable, and neither ID
grants authority by itself.

Spec: umbrella `docs/SEIF-CONTAINER-RUNTIME-SPEC.md`.

These artifacts are **CLI/git scope** — not pushed in engine CAS manifest (unlike `.seif/` sovereign store).
