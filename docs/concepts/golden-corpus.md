# Golden corpus

Deterministic parity vectors for cross-language canonicalization.

## Layout

```
tests/fixtures/
├── golden/                    # Evidence canonicalization (50 vectors)
│   ├── manifest.json
│   ├── inputs/                # Raw evidence inputs
│   └── fixtures/              # Expected canonical JSON + SHA-256
├── envelope/                  # SEIF-ENVELOPE-v1 (12 vectors)
│   ├── manifest.json
│   ├── inputs/*.seif
│   └── fixtures/*.json
└── seif-protocol-constants.json
```

Detail: [`../reference/fixtures-layout.md`](../reference/fixtures-layout.md)

## Golden evidence (50)

Covers:

- ASCII and UTF-8 (emoji, CJK, accents)
- Control bytes and binary blobs
- Large blobs (512KiB–1MiB)
- JSON shapes (null, arrays, nested metadata)
- Classification levels (public, internal, confidential)
- Evidence types (file, diff, module, commit, evidence-frame)
- Round-trip variants

Each fixture includes expected `canonical_sha256` for byte-identical verification.

## Envelope corpus (12)

Covers SCOPE_V3 fingerprint edge cases:

- Minimal public/internal
- Unicode bodies (emoji, CJK, diacritics)
- Nested body, multiline instruction
- Keys out of order (volatile section)
- Classification confidential
- Decay-exempt true/absent

Frozen rules: [`../docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md`](../docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md)

## Consumers

| Consumer | Usage |
|----------|-------|
| `src/seif_protocol_contract/envelope_v1.py` | Reference implementation |
| `seif-cli/tests/golden/` | Go parity |
| CI contract tests | Regression on spec changes |

Regenerate: [`../guides/regenerate-corpus.md`](../guides/regenerate-corpus.md)
