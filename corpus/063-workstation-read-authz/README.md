# 063 · workstation read authorization vectors

These CC0-1.0 vectors exercise the candidate contract in
`seif-protocol/spec/core/workstation-read-authorization.md`. They are outside
the conformance baseline. Every case is one offline request/evaluation with a
trusted principal supplied separately from caller data, current authority
state, an optional owner-side grant and expected internal reason. The expected
internal reason is test-only; the public denial remains the uniform
`NOT_AUTHORIZED` decision and must not reveal the failed check.

The independent test `tests/test_workstation_read_authz.py` validates grant and
decision JSON Schemas when the sibling `seif-schema` checkout is available,
then checks the normative action/resource-kind matrix, trusted target
resolution, exact-resource/action matching, self-only reads, source-owner
authority, classification, expiry, revocation and retention. It starts no
service and makes no network request. Green vectors establish conformance to
this candidate contract only; they do not establish that a runtime authenticates the
principal or protects the grant source.
