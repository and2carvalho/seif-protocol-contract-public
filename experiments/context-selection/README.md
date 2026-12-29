# Experimental C3 context-selection vectors

`selection-vectors.json` exercises two ranked orders for one eligible
snapshot, both directions of frontier traversal, UTF-8 budget accounting,
and invalid ranker results. Both orders use the same trace verifier.

`guru-routing.json` contains frozen executor-routing guidance used as test
data. The implementer profile selects guidance on assignment and escalation.
The verifier profile selects guidance on independence and fallback.
`guru-approval-authority.json` supplies independent approval test data.

Run with Python 3.10+ and `python -m pip install pytest jsonschema`, then
`python -m pytest experiments/context-selection` from this repository.
The adjacent `seif-schema` checkout supplies the experimental schemas.
Set `SEIF_CONTEXT_SCHEMA_DIR` to use another directory with those schemas.

Build the administrative client from the matching C3 checkout with
`go build -o /tmp/seif-c3-contract ./cmd/seif`. Set
`SEIF_CONTEXT_CLI_BIN=/tmp/seif-c3-contract` when running pytest to exercise
the full contract against the native CLI. The tests use disposable workspaces
and compare selection against the Python reference using the same serialized
policy bytes and projected candidate identities. They also check expansion
debits, budget denial, duplicate attempts, policy and snapshot freshness,
and the CLI's independent approval requirement.
