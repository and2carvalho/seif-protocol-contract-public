# Sync manifest wire shape — v0.5 (redirect stub)

> **Status:** REDIRECT STUB (2026-05-27). Content moved to [`protocol-spec-v0.md`](../protocol-spec-v0.md) §11.1.1 in DRAFT v0.5 (s263 consolidation, Path A — owner ratified per `DESIGN-MEMO-2026-05-27-engine-inbox-http-api-and-pod-fabric.md` §3.1).
>
> This file is preserved as a historical pointer so external links continue to resolve. No new content lands here; the v0.5 wire shape is normative in the main spec body.

## Where it went

| Was here | Now in |
|----------|--------|
| Manifest object (`entries[]` + `nucleus`) | [`protocol-spec-v0.md` §11.1.1](../protocol-spec-v0.md#1111-initiation-manifest--v05-shape) |
| Read surface (`/v1/sync/head`, `/v1/sync/manifest/{root}`, `/v1/sync/blob/{sha256}`) | [`protocol-spec-v0.md` §11.1.1](../protocol-spec-v0.md#1111-initiation-manifest--v05-shape) |
| Pod orchestration note (`seif --compose push`) | [`protocol-spec-v0.md` §11.1.1](../protocol-spec-v0.md#1111-initiation-manifest--v05-shape) |
| Parity matrix (Python / Go / engine) | [`protocol-spec-v0.md` §11.1.1](../protocol-spec-v0.md#1111-initiation-manifest--v05-shape) |
| JSON Schema pointer | [`docs/schemas/sync-manifest-v0.5.json`](schemas/sync-manifest-v0.5.json) (unchanged) |

## See also

- [`SYNC-MANIFEST-v0.6.md`](SYNC-MANIFEST-v0.6.md) — incremental delta extension on top of v0.5 (separate live side-doc; not consolidated in s263)
- [`protocol-spec-v0.md`](../protocol-spec-v0.md) — DRAFT v0.5 (s263)
- Umbrella [`PUSH-PULL-CLONE.md`](../../docs/PUSH-PULL-CLONE.md)
