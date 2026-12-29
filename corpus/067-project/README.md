# 067 · SEIF-PROJECT-v1

Candidate vectors for the combined project, workspace-composition, and runtime
contract. `valid/` contains the `default`, `full`, and explicit `simulation`
profiles. `compatibility/`
contains the supplied E38 `seif.runtime.v0` instance and the
`seif.project-runtime.v1` prototype alongside their normalized v1 documents
and field mappings. The full profile covers k8s namespace/image declarations and
per-machine cluster/host-port placement; the default profile forbids k8s until
its renderer exists. `invalid/` records a rule code for each rejection.
`performance/large-document-200kb.json` exercises the 1 MiB size limit and
sub-second validation requirement.

The `default` fixture declares the `api`, `studio`, and `workstation` modes as
separate services. They share one image reference and commit pin, and their
component union satisfies F1. The invalid vectors cover image or pin
divergence, Workstation host placement, host binds, missing commands, empty command arrays, empty executable tokens, and missing
required components. JSON Schema checks the per-service shape but
cannot compare image identity across array items; `tests/test_project.py`
enforces that F1 semantic rule and explicitly records that schema limitation.

The `simulation` fixtures cover portable workspace attachments, scoped access,
and declared Git worktree metadata strategies. `workspace_mappings[].workspace`
names the project workspace that receives a mount. By contrast,
`source.workspace` is resolved against the separately selected
`SEIF-WORKSPACE-v2` marker: `container.name` selects the marker root, and
`members[*].name` selects a member whose relative `path` is resolved from that
root. The selected marker is the authority for this local path and may declare
a sibling member with a relative `../` path. `source.path` is then resolved
relative to that selected root or member and must remain inside it. The
portable project document contains no machine-specific host path. Fixtures for
the selected root and sibling-member cases, with key-to-path checks, are in
`fixtures/selected-workspace/` and `tests/test_project.py`.

Runtime observations are separate and marked `provenance: observed`: an
observed `source_path` may be an absolute host path, while unresolved and
unavailable mappings carry a detail without claiming a resolved path. Ingress
observations likewise distinguish declared tailnet-only routes from observed
listeners and health. A missing listener or failed health check remains
`unavailable`.

The vectors contain no credentials. Container paths are allowed where the
contract identifies a container target. Simulation host-published Docker ports
are loopback-bound and remain distinct from Tailscale Serve routes; the default
profile stays private and rejects simulation mounts and ingress.
