# 079-build-manifest-v1

Normative conformance corpus for `seif.build-manifest.v1` (ratified via `decision-2026-12-25-build-manifest-v1-promotion`, digest `sha256:43475f303af5d90314a889e8d145be14baf9eb9e780cb28a9d2bc40ff0d81a50`, `owner:c5fdab2564f735d1`, `2026-12-25T14:08:13.96485Z`; outside the Protocol v0.1 conformance baseline).

- `valid/` covers a pinned build manifest with SDK and capabilities, a second manifest built from key-reordered effective configuration proving digest reproducibility, and a minimal manifest with `sdk_ref: null` and empty `capabilities_requested`.
- `invalid/` covers digest mismatch, volatile/unknown field rejection (`built_at`), unpinned runtime/SDK, empty/unsorted/duplicate dependency closure, unsorted capabilities, and wrong `project_ref.kind`.

Fixtures reused from `071-build-capability-profile`, `076-package-v1`, and `077-composition-v1`.
