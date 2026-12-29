# SYNC-MANIFEST v0.6 — incremental push

**Status:** Draft wire (2026-05-25) · extends [v0.5](SYNC-MANIFEST-v0.5.md)

## Motivation

Umbrella `.seif/` pushes with ~2k unchanged entries should not re-hash and POST a full manifest. v0.6 sends a delta against the remote HEAD manifest.

## Request fields (POST `/v1/sync`)

| Field | Type | Required |
|-------|------|----------|
| `manifest.entries` | array | yes — **changed or new** paths only |
| `manifest.base_manifest_sha256` | string (64 hex) | when incremental |
| `manifest.removed_paths` | string[] | optional — paths dropped since base |
| `manifest.nucleus` | object | unchanged from v0.5 |

Engine merges `base_manifest_sha256` blob with client delta before `needed_blobs` / gate / finalize.

## Client algorithm

1. `GET /v1/sync/head` → `manifest_sha256`
2. `GET /v1/sync/manifest/{manifest_sha256}` (filtered per ceiling)
3. Diff local `scan_scope` vs remote entries → `entries`, `removed_paths`, `base_manifest_sha256`
4. Upload missing blobs (bundle or parallel PUT) · finalize unchanged

## Compatibility

Engines without merge support treat unknown fields as opaque; clients SHOULD fall back to full manifest when base merge fails (503/422).
