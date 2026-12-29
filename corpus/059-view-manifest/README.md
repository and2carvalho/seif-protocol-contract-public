# 059 · view manifest vectors (candidate)

Vectors for the candidate profile `seif-protocol/spec/core/view-manifest.md`:
`seif.view.v1`, `seif.view-components.v1`, `seif.view-source-type.v1` and
`seif.view-app.v1`. The schemas are in `seif-schema/experiments/view/`. The
corpus is outside the conformance baseline. License CC0-1.0.

`tests/test_view_manifest.py` checks every case with its own readers and an
independent implementation of the rules. No network.

## Layout

- `index.json` lists every case. Each file under `valid/` and `invalid/` is
  exactly one case (an app package is a directory).
- `context` in the index is the default context of a case: the initial
  catalog and `registry`, the player's trusted registry (R24, spec section
  6.1). Each registry entry is `{id, version, digest, path}`, the definition an
  operator installed; the test checks that the file has that id, version and
  digest. A case MAY override `catalog` or `registry`. Every context registry
  passes R25: one entry per id.
- A `registry` case is the content of a trusted registry that a player loads:
  `entries`, in the form of `context.registry`, and `rules: ["R25"]` when the
  player refuses it. `path` is the definition the case is about. `view` and
  `view_resolution` give the resolution of a view once the registry is
  refused: no trusted source type at all.
- A valid case has `digest`, `H(J(value))` of the JSON value the file denotes
  (for an app package, of `seif-app.json`). A valid view MAY have
  `resolution`, the result of R16 and R17 in its context. A valid package MAY
  have `resolution`, one per view path, resolved against the registry and the
  package's requirements, never against its proposals.
- An invalid case has `rules`, the exact set of codes a validator reports, in
  the order of section 8 of the spec: `R2`, then `R1`, then `SCHEMA` when the
  schema refuses the file, otherwise every semantic rule that fails. A case
  with R codes passes the schema (for R1, on the lenient reading: last
  duplicate wins, aliases resolved, tags ignored).
- A case MAY have `max_seconds`, the time budget of a validator for the whole
  case (R2 first, then every other rule). Only `view-long-text` has it.
- `freshness` holds R18 vectors and `same_digest` pairs files whose values,
  and so digests, are equal (the JSON and YAML spellings of one view).
- `inert_strings` holds R7 one string at a time: `{text, inert, regex?,
  note?}`. `regex: true` means the string sits in a `pattern` of an embedded
  schema. The documented false positives are there with `inert: false`.
- `live_operations` holds the second table of R17: a `DEFERRED` operation of
  `seif.inspect.v2` resolved from the `operations[]` of a live response.
- `registry_acts` holds the operator's two acts of spec section 6.1, outside
  any manifest or package: `install` of a `definition`, and `reinstall` of
  `type` with the digest it `replaces`. The starting registry is
  `context.registry` unless the vector has `registry`. `expect` has the codes
  (`[]` or `["R25"]`) and the registry after the act, id to digest. A refused
  act leaves the registry unchanged; `refusal` names the way it is refused.

## Valid cases

| Case | What it shows |
|---|---|
| `catalog-core` | Initial catalog of slice D, the fourteen core components |
| `catalog-with-extension` | Same, plus the registered namespace `x-lab` |
| `source-type-graph`, `-inspect`, `-lab`, `-lcs` | `seif.graph.v1`, `seif.inspect.v2`, `legal-training-lab.snapshot.v1`, `langchain-seif.project-graph.v1` |
| `view-legal-training-lab` | Realistic lab view, real sources only; write operations `GATE_MISSING` |
| `view-carimbo-editorial` | Realistic Carimbó view, existing sources only (`langchain-seif.project-graph.v1`, `seif.inspect.v2`, `seif.graph.v1`): side inspector, tabs, project variable, node table with transforms, two operations `DEFERRED` to the inspect response |
| `view-unknown-sources-carimbo` | Resolution vector for unknown source types (not a realistic example): tabs, side region, vendor component; unpublished source types `UNAVAILABLE` with fallback |
| `view-minimal-json`, `view-minimal-yaml` | One text panel; same digest in JSON and YAML |
| `view-long-text` | Performance vector: a panel of an unknown vendor component whose open `options` hold 200000 characters with no `://` (200793 bytes, inside R2). Valid, and a validator MUST accept it in less than `max_seconds` (1). The lexical checks of R7 are linear, so it costs milliseconds; an unanchored URL pattern takes more than ten seconds on it |
| `view-compact` | Base of most invalid views |
| `view-vendor-fallback` | Unknown vendor component rendered by its core fallback |
| `view-registered-extension` | `x-lab` keys and component with the catalog that registers them |
| `view-all-features` | Every variable type, transformation, interaction and region role; a component version the catalog lacks; a deferred and an unknown operation |
| `view-future-renderer` | Valid, but `RENDERER_INCOMPATIBLE` with renderer 1.0.0 |
| `app-legal-training-lab`, `app-minimal` | Packages; the lab one requires two source types the registry holds with the same digests, and proposes the lab definition |
| `app-untrusted-proposal` | The package proposes `evil.control.v1` with `delete.production` declared `read`: `UNAVAILABLE` / `SOURCE_TYPE_UNKNOWN` |
| `app-proposal-shadows-trusted-type` | The package proposes another definition of the trusted lab type with `training.pause` as `read`: `UNAVAILABLE` / `SOURCE_TYPE_MISMATCH` |

The lab sources are those of `legal-llm-training` at
`03177cbb9517849245a08b13def912ff2e7d676d` (`scripts/lab_observability.py`):
the response schema follows `build_snapshot`, and the freshness limits are its
`STATUS_FRESH_SECONDS` (300) and `EVENT_FRESH_SECONDS` (900). Nothing in the
lab view comes from the reference images without a source: no A100, no
LegalBench-BR, no queue of 284.

`view-carimbo-editorial` is the second realistic example. Carimbó is a
langchain-seif project: its team, agents, tools and sources come from the
project graph that `langchain-seif projeto grafo --json` emits at `578c2d6`
(`src/langchain_seif/grafo_recursos.py`), and its SEIF state from `seif
inspect` and `seif graph`. Coverage, indicators and approvals have no
published source type, so the view has no panel for them, and a text panel
says so.

`view-unknown-sources-carimbo` is a resolution vector, not a realistic
example. It takes the layout needs of Carimbó, but
`carimbo.vigia-coverage.v1`, `carimbo.indicators.v1` and
`langchain-seif.approvals.v1` are working names that no producer publishes and
no registry of this corpus holds. Its panels on those sources resolve
`UNAVAILABLE` with their fallback message, and the approval operation
`UNAVAILABLE` / `SOURCE_TYPE_UNKNOWN`; the expected resolution is in the
index. The real source types of Carimbó come in slice I.

## Trust (R24)

A package can only require a source type by `{id, version, digest}`. A
bundled definition is a `proposal` for the preview. The views of a package are
validated against the definitions their requirements pin (proposals
included), which only checks that the package is coherent. Resolution uses the
registry alone: `app-untrusted-proposal` and
`app-proposal-shadows-trusted-type` are the two attacks, and
`app-proposal-version-mismatch` is a proposal that does not match its
requirement (`R23`).

## Registry (R25)

The registry is keyed by id. `registry-duplicate-id-other-version` is the
attack of the reverification: the operator's `legal-training-lab.snapshot.v1`
1.0.0 and a second definition 1.1.0 of the same id with `training.pause`
declared `read`. The player refuses the whole registry instead of keeping the
last (or the first) entry, so the lab view's `pause-training` is
`UNAVAILABLE` / `SOURCE_TYPE_UNKNOWN`, never `AVAILABLE`.
`registry-duplicate-id-same-version` is the same collision with one version,
and `registry-entry-digest-mismatch` an entry whose digest is not that of its
definition. `registry_acts` shows that an install of an id already present is
refused whatever its version, and that only a reinstall naming the current
digest replaces an entry.

## The 21 hostile manifests

`c15-recon-builder.md` section 5.2 measured 21 mutations against the earlier
proposal (`seif.workstation.view.v1`), 20 accepted. Its table names 19 of
them; H20 and H21 complete the set from the same principles (no credential, a
coherent grid). The mutations are rewritten in the vocabulary of this profile
and every one is refused now.

| Id | Mutation of the proposal | Here | Code |
|---|---|---|---|
| H01 | `data_sources.*.ref` is a URL | `sources.*.binding` is a URL | `SCHEMA` |
| H02 | `interactions[].target` is a URL | `navigate` to a URL view | `SCHEMA` |
| H03 | `panels[].options` with `{url, cmd}` | same | `R7`, `R9` |
| H04 | layout item names a missing panel | same | `R5` |
| H05 | `panels[].source` names a missing source | same | `R5` |
| H06 | `interactions[].operation` names a missing operation | same | `R5` |
| H07 | `operations[].ref.source` names a missing source | same | `R5` |
| H08 | `perspectives[].views[]` names a missing view | same | `R5` |
| H09 | duplicate panel ids | same | `R4` |
| H10 | `x: 23` with `columns: 12` | `columns: 12` (the grid has 24) | `SCHEMA` |
| H11 | `x + w > columns` | `col + width > 24` | `R6` |
| H12 | `external` source without alias | source without `binding` | `SCHEMA` |
| H13 | key `on` inside `options` | same | `R1` |
| H14 | `x-acme: {script: …}` without plugin | same | `R8` |
| H15 | `confirmation: none` on an approval | same | `SCHEMA` |
| H16 | `project.ref` without `lcs:` | `project.ref` without a kind | `SCHEMA` |
| H17 | `generated_at: "ontem"` | same | `SCHEMA` |
| H18 | 1.4 MB manifest with 400 panels | 400 panels (the size limit has its own case, `view-r2-oversized`) | `SCHEMA` |
| H19 | `release.digest` without `sha256:` (already refused) | same | `SCHEMA` |
| H20 | credential in source parameters | `params.token` | `R7`, `R11` |
| H21 | overlapping panels | same | `R6` |
