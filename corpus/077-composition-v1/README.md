# 077 · SEIF Composition and Provisioning v1 (candidate)

Corpus for `seif.composition.v1` desired state and the separate
`seif.composition-lifecycle.v1` observation. The contract connects exact
package pins, the existing source composition lock, Operation references for
mutations, and Observation references for verified results. It does not add
an executor or authority and is outside Protocol v0.1 conformance.

Valid lifecycle vectors cover desired state, dependency closure, planning,
authorization-required, materialization, verification, observation, drift,
rollback-required, rollback, and the final rollback observation. Invalid
vectors reject a skipped state, missing operation or observation references,
missing rollback target, incorrect operation reference kind, duplicate
closure/member entries, and a composition digest mismatch.

The build lock fixture and Package v1 manifest are references to existing
candidate corpus data. They are not rewritten by this corpus.
