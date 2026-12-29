# 061 · perception profile vectors (candidate)

Vectors for the candidate profile `seif-protocol/spec/core/perception-profile.md`:
`seif.perception-profile.v1` (what a project asks), `seif.perception-resolution.v1` (what a host
answers, item by item) and `seif.perception-event.v1` (what a host pushes to an agent), and a
`seif.perspective.v1` that carries a resolution. The schemas are in
`seif-schema/experiments/perception/`. The corpus is outside the conformance baseline. License
CC0-1.0.

`tests/test_perception_profile.py` checks every case with its own strict reader and an independent
implementation of the rules Q1 to Q13 (and P2 to P8 of corpus 060 for the perspective). No network.

## Layout

- `index.json` lists every case. Each file under `valid/<format>/` and `invalid/<format>/` is exactly
  one case. `format` is `profile`, `resolution`, `event` or `perspective`.
- A valid case has `digest`, `H(J(value))` of the JSON value the file denotes.
- An invalid case has `rules`, the exact set of codes a validator reports: `Q1` for the reading, then
  `SCHEMA` when the schema refuses the value, otherwise every semantic rule that fails (`Q2` to `Q13`;
  `P2` to `P8` for a perspective). A case with a Q code passes the schema; a file that breaks `Q1` is
  read leniently (last duplicate wins) so the rest can still be checked. A case that needs the
  identifiers of other parties (`Q13`) lists them in `others`.
- `Q4` (a request is not authority) is enforced by the closed objects and sets of the schema, so its
  cases are `SCHEMA` cases. The test also checks that each one holds a property that the profile does
  not define.
- Each vector is a valid document changed in one place, so that a case breaks the rule it is about and
  no other.

## What the cases show

- **A profile requests, it never authorizes.** A profile with `allow`, `grant`, `authorize` or a
  credential is refused by the schema. A request for another task or another workspace is a valid
  request (`profile-another-task-is-a-request`), and the host answers it with `allowed: false` and
  `SCOPE_OTHER_TASK` or `SCOPE_OTHER_WORKSPACE` (`resolution-other-task-denied`,
  `resolution-other-workspace-denied`). A resolution that allows it, or that enables what it does not
  allow, breaks `Q10` and `Q6` (`other-task-allowed`, `denied-but-enabled`).
- **Four facts, not one.** Each item has `requested`, `allowed`, `enabled` and `effective`. An item can
  be allowed and not enabled (`resolution-capability-paused`), enabled and stale
  (`resolution-expired-is-stale`), enabled with an unknown daemon (`resolution-daemon-unreachable`),
  or stopped by the host (`resolution-stopped-by-the-host`).
- **The host lowers and never raises.** `resolution-clamped` grants a validity under the one asked.
  `granted-validity-above-requested` and `granted-interval-changed` are refused (`Q6`).
- **An expired signal is stale.** `expired-asserted-fresh` and `evidence-from-the-future` break `Q7`.
  `effective-state-stopped` and `effective-state-done` are states the format does not have. The
  boundary is exclusive (`resolution-boundary-is-stale`).
- **No heartbeat in prompts.** A change of state is an event; a signal that stayed fresh is not
  (`heartbeat-as-a-change`, `Q12`). A host that loses an event is told by the jump of `counter`
  (`change-jumps-the-counter`, `Q11`), and a new subscription starts with a `resync` that carries the
  resolution (`event-resync`).
- **No other party.** An event never names the executor of another consumer (`Q13`).

## Valid cases

| Case | Format | What it shows |
|---|---|---|
| `profile-agent-full` | profile | A profile for an agent of the cycle c15: three signals (a claim renewal, a daemon heartbeat, a session presence) and three events (graph, signals, task), each with interval, validity, scope, stop and failure policy. It asks. Nothing in it grants. |
| `profile-another-task-is-a-request` | profile | A request that names another task and another workspace is a valid request. A host refuses it (the resolution vectors show allowed false). The profile does not authorize and a validator does not decide what a host allows. |
| `profile-empty` | profile | A project that declares no profile. The document is valid and asks nothing. |
| `profile-human-minimal` | profile | A person at a terminal asks only for the presence of the session. No client, role or cycle: it applies to any human. |
| `profile-two-without-overlap` | profile | Three profiles that cannot apply to the same subject: two clients and a human. The same item id in two profiles is fine, ids are unique inside a profile. |
| `resolution-applied` | resolution | Four items, each requested, allowed, enabled and effective. The claim renewal is fresh by the expiry the claim record declares (source). The heartbeat, the presence and the graph channel are fresh by the validity that the host granted (profile). |
| `resolution-both-scopes-other` | resolution | Another workspace and another task: the workspace is checked first. |
| `resolution-boundary-is-stale` | resolution | The instant of the resolution equals valid_until: the boundary is exclusive, so the signal is stale. |
| `resolution-capability-paused` | resolution | Allowed, but the operator of the host keeps the capability paused: not enabled, and nobody renews the claim. What is effective is what the claim record says, whoever renewed it: it expired 10 minutes ago, so it is stale. Stale is not stopped. |
| `resolution-clamped` | resolution | The profile asked for a validity of 7200 seconds and the host grants 3600. The host lowers, never raises. The reason is CLAMPED. |
| `resolution-daemon-unreachable` | resolution | The producer could not reach the daemon. Whether the item is applied is unknown (null), not false. The claim record is still readable and fresh. |
| `resolution-denied-capability-absent` | resolution | The host has no capability that carries a graph channel. |
| `resolution-denied-interval-below-floor` | resolution | An interval under the floor of the host is refused. The host does not apply it more often than that. |
| `resolution-denied-no-identity` | resolution | A claim renewal acts on the claims of the consumer. A consumer that declares no executor cannot have it. |
| `resolution-expired-is-stale` | resolution | An expired signal is stale. The renewal is enabled and the claim still expired: the evidence is old, and nothing says the consumer stopped. |
| `resolution-failure-limit` | resolution | Renewals failed three times in a row and the policy of the item is to stop. |
| `resolution-no-claim` | resolution | The consumer holds no claim: there is nothing to renew. The item is allowed and not enabled, and nothing is observed. |
| `resolution-no-profile` | resolution | The workspace declares no profile: no items, and the reason. |
| `resolution-no-profile-for-subject` | resolution | A profile exists and none applies to this subject (and the subject is outside a workspace). |
| `resolution-not-reported` | resolution | The daemon answered and does not report this item: enabled is unknown, and nothing was observed. |
| `resolution-other-task-denied` | resolution | The profile asks for the signals of another task (c99). The host refuses with SCOPE_OTHER_TASK. Nothing is enabled and nothing is observed for it. A profile does not widen what its consumer may see. |
| `resolution-other-workspace-denied` | resolution | The profile asks for events of another workspace. The host refuses with SCOPE_OTHER_WORKSPACE. |
| `resolution-stopped-by-the-host` | resolution | The claims were released, so the host stopped renewing them. That is the host ending its own application. The state of the evidence is stale, and the format says nothing about the work of the consumer. |
| `event-failure` | event | Three renewals failed in a row, as the profile said to report. |
| `event-first-after-resync` | event | The first change after a resync with n 5. |
| `event-graph-hint` | event | The graph changed where it touches the workspace of the consumer. It names nothing: the consumer reads the graph again. |
| `event-resync` | event | A new subscription starts with the resolution of the consumer. The counter 5 is the one the next event chains from. A consumer that lost events or reconnected resynchronizes here. |
| `event-state-change` | event | A claim that was fresh is stale. This is the only kind of event about a signal: a state that changed. |
| `event-stopped-item` | event | The host stopped renewing the claims because they were released. |
| `event-stopped-stream` | event | The session of the consumer has no live holder: the stream ends. |
| `event-task-hint` | event | The active task of the workspace changed. |
| `perspective-with-perception` | perspective | The perspective of an agent that carries the resolution of its profile. The scope of the resolution is the workspace and the cycle of the situation. The signal the item observes is the claim_renewal of the same document. The profile adds nothing to limits and nothing to unknowns. |

## Invalid cases

| Case | Format | Codes | What it shows |
|---|---|---|---|
| `allow-property-on-the-profile` | profile | SCHEMA | A property that says allow. A profile requests and never authorizes, so the format has no such property. |
| `authorize-on-an-item` | profile | SCHEMA | An item that authorizes itself. |
| `claim-released-on-a-heartbeat` | profile | Q3 | The claim-released condition is for a claim renewal only. |
| `consumer-is-a-browser-session` | profile | SCHEMA | A browser session of the Workstation reads only and takes no profile in this version. |
| `credential-in-the-consumer` | profile | SCHEMA | A credential in a profile. A profile carries none: a host holds its own. |
| `duplicate-key` | profile | Q1 | A key twice in one object: two readers pick different values. |
| `event-source-unknown` | profile | SCHEMA | An event source outside the closed set. |
| `failure-action-unknown` | profile | SCHEMA | A failure policy that never gives up is not one of report or stop. |
| `fractional-interval` | profile | Q1, SCHEMA | An interval written as a fraction. The profile has integers only. |
| `grant-of-capabilities` | profile | SCHEMA | A profile that grants a capability to its consumer. |
| `interval-zero` | profile | SCHEMA | An interval of zero. |
| `item-id-used-twice` | profile | Q2 | An id is unique among the signals and the events of a profile. |
| `items-out-of-order` | profile | Q2 | Signals are in byte order of id. |
| `overlap-through-the-cycle` | profile | Q5 | A profile for a cycle and one for a client overlap for a client in that cycle. |
| `overlapping-profiles` | profile | Q5 | A profile for any agent and one for claude-code both apply to a claude-code agent. There is no precedence to settle: the document is invalid. |
| `profile-id-used-twice` | profile | Q2 | Two profiles with the same id. |
| `profiles-out-of-order` | profile | Q2 | Profiles are in byte order of id. |
| `scope-is-a-path` | profile | SCHEMA | A scope that is a path. A scope is the word own or an id. |
| `scope-without-task` | profile | SCHEMA | A scope has both task and workspace. |
| `signal-activity-evidence` | profile | SCHEMA | Activity evidence cannot be kept alive by a host: it is only observed. |
| `signal-without-stop-condition` | profile | SCHEMA | A request that never ends: no condition and no instant. |
| `stop-condition-repeated` | profile | SCHEMA | A stop condition twice. |
| `stop-condition-unknown` | profile | SCHEMA | A stop condition outside the closed set. |
| `validity-below-interval` | profile | Q3 | The evidence would expire before the next application: the signal would be stale between beats. |
| `validity-beyond-a-day` | profile | SCHEMA | A validity above 86400 seconds. |
| `allowed-without-granted` | resolution | SCHEMA | An item that is allowed says what was granted. |
| `clamped-but-not-lowered` | resolution | Q6 | CLAMPED is for a validity that was lowered. |
| `daemon-stopped` | resolution | SCHEMA | The daemon is reachable or unreachable. Unreachable is not stopped. |
| `denied-but-enabled` | resolution | Q6 | An item that asks for another task, is refused, and is enabled all the same. A profile never authorizes: what is not allowed is never enabled. |
| `denied-but-observed` | resolution | Q6 | A refusal that still carries an observation. The host reads nothing for an item it does not allow. |
| `denied-enabled-for-another-reason` | resolution | Q6 | An item that is not allowed is not enabled because it is not allowed, not because of another reason. |
| `denied-without-reason` | resolution | SCHEMA | A refusal says why. |
| `effective-state-done` | resolution | SCHEMA | Another word for the same inference. |
| `effective-state-stopped` | resolution | SCHEMA | A state that says stopped. The format has fresh, stale and unknown only. |
| `enabled-false-without-reason` | resolution | SCHEMA | An item that is not enabled says why. |
| `enabled-true-with-a-reason` | resolution | SCHEMA | An item that is enabled has no reason to be off. |
| `enabled-unknown-with-a-false-reason` | resolution | SCHEMA | An enabled that is unknown (null) has the reasons that say the producer could not tell. |
| `evidence-from-the-future` | resolution | Q7 | Evidence dated after the resolution is not evidence. |
| `expired-asserted-fresh` | resolution | Q7 | The evidence expired ten minutes ago and the signal is still called fresh. Expired evidence is stale. |
| `fresh-without-validity` | resolution | SCHEMA | A fresh signal says until when it holds. |
| `grant-on-the-item` | resolution | SCHEMA | A resolution carries no grant of its own: allowed is the host's decision on the item. |
| `granted-interval-changed` | resolution | Q6 | The host grants a different interval than the one asked. |
| `granted-validity-above-requested` | resolution | Q6 | The host grants more than the profile asked. |
| `granted-validity-below-interval` | resolution | Q6 | A grant whose validity is under its interval: the evidence would expire before the next application. |
| `item-id-twice` | resolution | Q9 | An id appears once. |
| `items-out-of-order` | resolution | Q9 | Items are in byte order of id. |
| `lowered-without-clamped` | resolution | Q6 | A validity that was lowered says CLAMPED. |
| `no-profile-with-items` | resolution | Q8 | A resolution without a profile has no items. |
| `no-profile-without-reason` | resolution | Q8 | A resolution without a profile says why. |
| `other-task-allowed` | resolution | Q10 | A request for the task c99 from a subject in c15, and the host allowed it. A profile never widens what its consumer may see. |
| `other-workspace-allowed` | resolution | Q10 | A request for another workspace that was allowed. |
| `other-workspace-with-the-task-reason` | resolution | Q10 | Both scopes are other. The workspace is checked first, so the reason is SCOPE_OTHER_WORKSPACE. |
| `own-task-refused-as-other` | resolution | Q10 | A request for the own task refused as another task. A refusal for scope needs a scope that is not the subject's. |
| `profile-with-a-reason` | resolution | Q8 | A profile that applies has no reason to be missing. |
| `stale-before-it-expired` | resolution | Q7 | A signal called stale while it is still inside its validity. |
| `unknown-without-reason` | resolution | SCHEMA | An unknown observation says why. |
| `change-jumps-the-counter` | event | Q11 | The event says that it follows 7 and it is the 9th. A follower that holds 7 sees that one was lost and reads again. |
| `change-with-an-executor` | event | SCHEMA | An event has no property for another party. |
| `change-without-changes` | event | SCHEMA | A change event holds at least one change. |
| `counter-zero` | event | SCHEMA | The counter starts at 1. |
| `event-kind-heartbeat` | event | SCHEMA | A heartbeat is not an event kind: heartbeats stay in the host. |
| `event-names-another-consumer` | event | Q13 | The event names an item that is the executor of another consumer. |
| `failure-with-zero-count` | event | SCHEMA | A failure is at least one. |
| `first-change-chains-to-itself` | event | Q11 | A change follows something: previous_counter is counter minus one. |
| `heartbeat-as-a-change` | event | Q12 | A signal that stayed fresh is a heartbeat. Heartbeats are not events: the consumer reads their effect in effective. |
| `hint-with-another-reason` | event | SCHEMA | A hint is only that something changed. It names nothing. |
| `instance-is-not-hex` | event | SCHEMA | The daemon instance is 16 hex digits. |
| `resync-with-a-source` | event | SCHEMA | A resync has no source: it is the whole resolution. |
| `resync-without-snapshot` | event | SCHEMA | A resync carries the resolution. |
| `snapshot-of-another-task` | event | Q10 | The resolution inside a resync follows the same rules: it allowed a request for another task. |
| `state-to-stopped` | event | SCHEMA | A signal moves between fresh, stale and unknown. There is no state for stopped. |
| `stopped-does-not-chain` | event | Q11 | The end of the stream chains like a change. |
| `perspective-denied-item-observed` | perspective | Q6 | An item the host refused and a fresh observation for it, inside a perspective. |
| `perspective-perception-of-another-task` | perspective | Q10 | The resolution describes another task than the situation of the same document. |
