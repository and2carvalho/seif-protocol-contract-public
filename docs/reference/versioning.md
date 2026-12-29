# Versioning

Policy for `seif-protocol-contract` wire shapes.

## Phases

| Phase | Tag | Stability | Consumer pin |
|-------|-----|-----------|--------------|
| **v0** (current) | None / draft | Breaking changes allowed | Commit SHA |
| **v1.0** | `v1.0.0` | Frozen wire shapes | Semver tag |
| **post-v1.0** | semver | Additive = minor; breaking = major | `^1.x` |

## v0 rules (Phase A)

- `protocol-spec-v0.md` may change section numbers and shapes
- Envelope v1 canonicalization is **frozen separately** — do not break without major process
- Consumers pin exact git SHA in CI:

  ```toml
  seif-protocol-contract @ git+https://github.com/.../seif-protocol-contract.git@abc123
  ```

## v1.0 exit gate

Per `.seif/cycles/s102-phase-a-foundation-OPEN.seif`:

- All Phase A consumer repos run contract tests green against pinned commit
- Wire shapes tagged `v1.0.0`
- Open issues in spec §10 resolved or explicitly deferred

## Spec vs package version

| Artifact | Version |
|----------|---------|
| `protocol-spec-v0.md` | v0.5 draft (document revision) |
| Python package | Follows git tags post-v1.0 |
| Envelope spec | v1 FROZEN (independent lifecycle) |

## Breaking change process (post-v1.0)

1. Spec PR with migration note
2. Regenerate affected golden fixtures
3. Bump major version
4. Update all consumer SHA pins in coordinated release

## See also

- Spec §9 Versioning and evolution
- [`../concepts/wire-spec.md`](../concepts/wire-spec.md)
- [`../../docs/internal/doc-ownership.md`](../../docs/internal/doc-ownership.md)
