# Fixtures layout

```
tests/
├── conftest.py
├── test_spec_meta.py
├── server/                    # Against running engine/log
│   ├── test_auth.py
│   ├── test_sign.py
│   ├── test_evidence.py
│   ├── test_log_proof.py
│   ├── test_quota.py
│   └── test_workspace.py
├── client/
│   ├── conftest.py
│   ├── cli/
│   │   ├── test_seif_cli_invocation.py
│   │   ├── test_seif_sign_emission.py
│   │   └── test_seif_verify_emission.py
│   └── skill/
│       ├── test_skill_md_invariants.py
│       └── test_skill_emission.py
└── fixtures/
    ├── seif-protocol-constants.json
    ├── golden/
    │   ├── manifest.json      # Index of 50 evidence vectors
    │   ├── inputs/            # Raw inputs (when present)
    │   └── fixtures/          # 001–050 expected JSON + hashes
    └── envelope/
        ├── manifest.json      # Index of 12 envelope vectors
        ├── inputs/            # 001–012 .seif files
        └── fixtures/          # Expected fingerprint JSON
```

## Manifest format

Each `manifest.json` lists fixture IDs, descriptions, and file paths. Tests discover vectors via manifest — do not hardcode file lists in test bodies.

## Package layout

```
src/seif_protocol_contract/
└── envelope_v1.py             # Reference SCOPE_V3 implementation
```

## Related consumer paths

| Repo | Path |
|------|------|
| seif-cli | `tests/golden/` |
| seif-engine | CI imports contract tests |
| umbrella | `docs/SEIF-ENVELOPE-v1-SPEC.md` |
