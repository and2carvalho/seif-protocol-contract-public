# 072 · SEIF Object Reference v1

Candidate vectors for `seif.object-ref.v1` and
`seif.object-resolution.v1`. References carry explicit kind and scope, with
optional version/content pins. Resolution distinguishes `known` from
`unknown`; neither state grants access. Schema validation covers closed
shapes and digest syntax. The semantic check also rejects a `known` result
whose resolved pin disagrees with the requested pin.

All identifiers and digests are synthetic. These vectors contain no paths,
credentials, or claims of cryptographic provenance.
