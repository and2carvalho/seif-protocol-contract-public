# 076 · SEIF Package v1 (candidate)

Corpus for the generic declarative package manifest `seif.package.v1` and its
separate lifecycle observation `seif.package-lifecycle.v1`. The schemas are in
`seif-protocol/spec/core/schemas/`; this corpus is outside the Protocol v0.1
conformance baseline.

The valid package declares origin/license, a dependency, a runtime
requirement, requested capability, content digest/size, and a composition
point. It contains no executable bytes and makes no grant. Lifecycle vectors
cover each state from `discovered` through `activated`, including inert import
and an activation decision reference. Invalid vectors reject attempted grants,
unknown members, duplicate dependencies, content digest mismatch, activation
without a decision, and skipped lifecycle states.

A lifecycle `activated` label is only an observation. Consumers must resolve
the referenced decision with its owning authority and verify the exact package
digest and composition. The package request never authorizes that transition.
