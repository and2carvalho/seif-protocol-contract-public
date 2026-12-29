# SEIF-ENVELOPE-v1.1 — Canonicalization

**Scope:** `envelope_frontmatter_plus_body_excluding_volatile`

1. Frontmatter keys emit in `frontmatter_key_order` from `canonicalization.json`.
2. Volatile keys are excluded from the identity hash: `integrity_hash`, `key_fingerprint`, `signature`, `fingerprint`, `generated_at`, `status`, `updated_at`, `consumed`, `consumed_at`, `consumed_in_cycle`, `quarantine_reason`, `quarantined_at`, `superseded_by`, `parked_at`.
3. Body encoding:
   - absent `content_type` ⇒ `application/json` (v1 hash compatibility)
   - `application/json` ⇒ canonical JSON body bytes
   - `text/markdown` ⇒ raw markdown body bytes
4. Do not emit `content_type: application/json`; omission preserves v1 hashes.
5. Lifecycle state is authoritative only in volatile frontmatter. Filename suffixes, sidecars, and indexes are derived.

> Generated from `canonicalization.json`; do not edit by hand.
