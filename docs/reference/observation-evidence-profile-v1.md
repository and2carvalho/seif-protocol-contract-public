# Observation-to-Evidence profile v1

This is an **EVIDENCE_PROFILE**, not a protocol.  An observation is represented
as a `SEIF-EVIDENCE-v1` artifact.  The bounded profile surface is
`artifact.metadata.observation`; other Evidence metadata remains governed by
the existing Evidence contract. No `SEIF-OBSERVATION-v1` wire stamp or schema is added.

## Mapping

Required `metadata.observation` fields are `profile: "observation-evidence/v1"`,
`observation_type`, `observed_at`, and `sourceRevision`. `observation_type` is
syntax-only and opaque: the contract defines no vertical vocabulary. `observed_at`
uses the existing SEIF timestamp representation and canonicalization. `sourceRevision`
is an opaque immutable source identity, never Git-specific, and is preserved unchanged.
It is not the implementation/producer revision; that remains separate SOURCE_REVISION_EVIDENCE.
`artifact.kind` is `evidence_frame`; `artifact.content_type` is
`application/json`; `artifact.content` is the observation payload as supplied by
the producer.  `classification` remains the Evidence classification.

Optional `metadata.observation` fields are `subject_ref`, `actor_ref`,
`correlation_id`, and `labels`. References are opaque. `labels` uses the existing
deterministic Evidence JSON representation and cannot encode profile fields.

Version is exact: only `observation-evidence/v1` is accepted. The bounded
`metadata.observation` object uses an allowlist and rejects unknown keys. This
does not reject adjacent generic Evidence metadata. Unknown payload fields are
preserved because the profile does not own payload semantics.

The canonical bytes and SHA-256 are the existing Evidence canonicalization over
the complete Evidence artifact.  Object-key order is therefore insignificant;
arrays retain order.  Signatures, when present, are the existing Ed25519
Evidence signature over those canonical bytes.  An altered canonical artifact
or signature is invalid.  `sourceRevision` is not normalized, derived, or
replaced; it must survive byte-for-byte through an adapter round trip.

## Directionality

The vectors specify the shared contract input and expected outcome.  Go,
Engine, and Log must independently consume them after their own prospective
bindings.  Go-to-Python and Python-to-Go production/validation are required;
Log is a validator/reader where its Evidence boundary is exposed.
