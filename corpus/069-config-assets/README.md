# 069 — SEIF configuration assets candidate vectors

Offline conformance vectors for `SEIF-CONFIG-ASSETS-v1` (`v1`: D1, D2, D3, D5),
covering layered presets, dual-plane resolution (`authority_digest` vs. `effective_digest`),
omission of preference-only layers from `default-inheritance-v1` R4, offline
content-pinned `extensions.{schema_ref, fields}` with `SEIF-EXT-SCHEMA-PROFILE-v1`
(`RE2 ∩ ECMA-262`), `SEIF-REGISTRY-v1` `host_hard_limits` clamping (an absent
`host_hard_limits` is recorded as `undeclared` and contributes no host ceiling;
a present but malformed one fails closed), offline pinned-asset resolution against
the workspace `.seif/assets` store (`asset-versioning.md` `label_set` `production`,
`R2 unavailable-source` when absent), `#13` consent for widening switches (treating
absent ceilings/allowlists/`required_layers` as widest and composing `context_policy`
per field including `required_layers` as `narrow_union`), strict JSON / secret /
absolute-path rejection, unclassified field fail-closed rejection, and a ~200 KB
performance vector.
