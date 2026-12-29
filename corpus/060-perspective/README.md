# 060 · perspective vectors (candidate)

Vectors for the candidate profile `seif-protocol/spec/core/perspective.md`:
`seif.perspective.v1`, a read-only description of where the party that asks
stands. The schema is in `seif-schema/experiments/perspective/`. The corpus is
outside the conformance baseline. License CC0-1.0.

The profile specializes `seif-protocol/spec/core/contracts/perspective.v1.md`.
These vectors exercise observer and scope facts, explicit unknowns, freshness,
and the perspective source type used by a view. Stable object selection and
inspectable filters are obligations of the consuming `seif.view.v1` definition
under `seif-protocol/spec/core/view-manifest.md`; they do not add fields to the
perspective wire format.

`tests/test_perspective.py` checks every case with its own strict reader and an
independent implementation of the rules P1 to P8. No network. The source type case is also
checked with the helpers of `tests/test_view_manifest.py` (corpus 059): its schema, its inert
strings and the declaration of each output path in the wire schema of the perspective.

## Layout

- `index.json` lists every case. Each file under `valid/` and `invalid/` is exactly one
  case.
- A valid case has `digest`, `H(J(value))` of the JSON value the file denotes.
- An invalid case has `rules`, the exact set of codes a validator reports: `P1` for the
  reading, then `SCHEMA` when the schema refuses the value, otherwise every semantic rule
  that fails (`P2` to `P8`). A case with a P code passes the schema; a file that breaks `P1`
  is read leniently (last duplicate wins) so the rest can still be checked. A case that
  needs the identifiers of other parties (`P8`) lists them in `others`.
- `P4` is enforced by the closed sets and the pairing of the schema, so its cases are
  `SCHEMA` cases; the test also runs the rule on them without the schema.
- The vectors are made of one document that is valid, changed in one place. Each revision
  is recomputed, so that a case breaks the rule it is about and no other.

## What the cases show

- **An expired signal is stale, never stopped.** `agent-expired-signals` is the same agent
  half an hour later: the claim, the session entry and the output are stale, and a daemon
  that did not answer is unknown. `signal-expired-asserted-fresh` is the invalid case that
  calls them fresh, and `signal-state-stopped` and `signal-state-dead` are the states the
  format does not have.
- **Three spaces, kept apart.** A position, radius or size inside the coordinate of
  belonging, the layout or the attribute space is refused by the schema. A limit whose
  source is the layout or the attribute space is refused too: layout and proximity grant
  nothing.
- **Others are counted.** `agent-others-counted` has the checkout held by another, claimed
  paths and room members as numbers. `room-lists-other-members` and `claims-listed-by-id`
  are refused, and the `P8` cases name a party that is not the subject.
- **A browser session is not an agent.** `workstation-session` has no executor, a read-only
  surface and no workspace. `browser-session-with-an-executor` and
  `workstation-channel-for-an-agent` break `P7`.
- **Unknowns are explicit.** Each missing value has its entry and each entry points at a
  missing value (`P3`). A context without a trace stays unknown and lists nothing.
- **Secrets and paths.** An absolute path in a branch or in an executor id is refused.

## Valid cases

| Case | What it shows |
|---|---|
| `agent-fresh` | An agent in a workspace with a pod, a live claim and the four signals fresh. Layout and attribute space are references only; the coordinate is the one of the graph. Context is unknown: nothing traces a delivery. |
| `agent-expired-signals` | Half an hour later. The claim, the session entry and the output are stale: old, not stopped. The daemon did not answer and is unknown, not stopped. Nothing here says the agent stopped. |
| `human-outside-workspace` | A person in a plain shell outside any workspace. Everything that is not known is null and has its unknown. The daemon answered. |
| `workstation-session` | The browser session of the Workstation asks. The subject is the session, not an agent: no executor, read-only surface, no workspace. No record of any agent is read. |
| `agent-context-known` | A context with a trace of delivery: the references are in the order they were delivered. Without a trace the context is unknown, never reconstructed. |
| `agent-others-counted` | Other parties limit the agent. The checkout lease is held by another, three paths are claimed by others, two others are in the room. They appear only as numbers: no executor, session, claim id, path or message. |
| `agent-claims-mixed` | Two claims: one renewed, one expired exactly at the instant of the perspective (the boundary is exclusive). The signal is stale because one is not fresh; the latest renewal is the observed_at and the earliest expiry the valid_until. |
| `source-type-perspective` | The perspective as a source type of the view contract: outputs subject, situation, signals and limits, all records. The response is the wire schema seif.perspective.v1 of the candidate registry. No operation. |

## Invalid cases

| Case | Codes | What it shows |
|---|---|---|
| `signal-state-stopped` | SCHEMA | A signal state that says stopped. The format has fresh, stale and unknown only: an expired signal never becomes stopped. |
| `signal-state-dead` | SCHEMA | Another word for the same inference. |
| `visual-coordinate-in-membership` | SCHEMA | A position inside the logical coordinate of belonging. Position is layout and is not part of this profile. |
| `visual-coordinate-beside-the-coord` | SCHEMA | A radius next to the coordinate. |
| `layout-with-position` | SCHEMA | The layout space carries a reference to a view, not a position or a size. |
| `attribute-space-with-coordinates` | SCHEMA | The attribute space carries a reference, not a point. |
| `layout-reference-is-a-url` | SCHEMA | The layout reference is `view:<id>`, never an address. |
| `authority-from-layout` | SCHEMA | A limit whose source is the layout. Moving an element in the layout never changes what the subject may do. |
| `authority-from-attribute-space` | SCHEMA | A limit whose source is the attribute space. Proximity is neither membership nor authorization. |
| `denied-code-with-the-wrong-source` | SCHEMA | Each denied code has one source. |
| `claims-limit-without-count` | SCHEMA | The claims of others are a number, so the entry has a count. |
| `fresh-without-validity` | SCHEMA | A fresh signal says until when it holds. |
| `unknown-signal-with-validity` | SCHEMA | An unknown signal has no validity: nothing was seen. |
| `context-known-without-trace` | SCHEMA | A known context needs the trace of its delivery. |
| `context-unknown-with-delivered` | SCHEMA | A context that is unknown lists nothing: it is not reconstructed from policy. |
| `absolute-path-in-the-branch` | SCHEMA | No string holds an absolute path. |
| `executor-id-is-a-path` | SCHEMA | An id is never an absolute path. |
| `room-lists-other-members` | SCHEMA | Other members are a count, never a list. |
| `claims-listed-by-id` | SCHEMA | The claims of others are a count: no claim id, no path. |
| `unknown-property` | SCHEMA | A property the profile does not define. |
| `unknown-code-outside-the-set` | SCHEMA | An unknown code that infers a stop. |
| `capability-source-is-not-the-daemon-config` | SCHEMA | A capability comes from the daemon configuration. |
| `signal-expired-asserted-fresh` | P2 | The perspective is half an hour after the evidence, and every signal is still called fresh. Expired evidence is stale. |
| `signal-from-the-future-asserted-fresh` | P2 | Evidence dated after the perspective is not evidence. |
| `stale-before-it-expired` | P2 | A signal called stale while it is still inside its validity. |
| `unknown-signal-without-entry` | P3 | A signal that is unknown has an entry in unknowns that says why. |
| `null-workspace-without-entry` | P3 | A null workspace says why it is null. |
| `entry-for-a-value-that-is-there` | P3 | An unknown entry for a signal that was seen. |
| `context-unknown-without-entry` | P3 | A context without a trace says it has none. |
| `capabilities-out-of-order` | P5 | Lists are in canonical byte order. |
| `unknowns-out-of-order` | P5 | The unknowns are in byte order of the field, then the code. |
| `revision-of-another-content` | P6 | The revision is the digest of the content without the timestamps. |
| `browser-session-with-an-executor` | P7 | A browser session is not an agent: it has no executor and the surface is the workstation. |
| `workstation-channel-for-an-agent` | P7 | The channel workstation is for a browser session only. |
| `declared-without-an-executor` | P7 | An assurance of declared needs a declared executor. |
| `another-executor-in-the-objective` | P8 | The document names a party that is not the subject. |
| `another-claim-id-in-the-branch` | P8 | A claim id of another party. |
| `duplicate-key` | P1 | A key twice in one object: two readers pick different values. |
| `non-integer-number` | P1 | A number written as a fraction. This profile has integers only. |

## Source type

`valid/source-types/seif.perspective.v1.source-type.json` is the perspective as a source type of the
view contract (`seif.view-source-type.v1`): outputs `subject`, `situation`, `signals` and
`limits`, all records, at the paths of the same name. The adapter is `http-json`: the
Workstation reads it from its own local listener (`GET /v1/local/perspective`), and the subject
is the session of the browser. It declares no operation. It is not installed in the default
context of corpus 059: an operator installs it in the trusted registry of a player.
