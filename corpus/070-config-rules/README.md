# 070 — SEIF configuration rules candidate vectors

Offline conformance vectors for `SEIF-CONFIG-RULES-v1` (`v1`: D4), sibling to
`069-config-assets`. Covers:

- Closed JSON AST (`depth <= 4`, `<= 32` nodes, no floats/NaN/unsafe integers)
- Explicit Kleene K3 trivalent evaluation (`NOT`, `AND`, `OR`) and mandatory
  `on_unknown` (`"skip"` required on `select_preset`)
- Closed non-granting effects (`select_preset`, `cap_max_agents`, `deny_spawn`)
- Closed 5-fact vocabulary with `epistemic_origin: "declared"` restriction on
  `room.agent_count` (narrowing-only) and `UNKNOWN` when daemon is inactive
- `cap_max_agents` `min` composition into `rule_cap_max_agents`, `deny_spawn`
  dominance, fail-closed same-priority `select_preset` conflict, declared
  `cooldown_seconds`, anti-TOCTOU `on_spawn` revalidation, and `D4 x D5` `#13`
  `consent_ref` for widening `select_preset`
- ~200 KB performance vector validating under 1 second
