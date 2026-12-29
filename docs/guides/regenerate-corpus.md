# Regenerate corpus

Golden fixtures are **checked in** — regeneration is intentional and review-heavy.

## When to regenerate

- Spec change to canonicalization rules (envelope v1 is frozen — avoid)
- New evidence type or edge case approved in spec
- Bug fix in reference impl that changes expected SHA-256

## Envelope fixtures

1. Add input `.seif` to `tests/fixtures/envelope/inputs/`
2. Run reference impl to produce expected JSON
3. Add entry to `tests/fixtures/envelope/manifest.json`
4. Commit input + fixture + manifest together

Reference: `src/seif_protocol_contract/envelope_v1.py`

## Golden evidence fixtures

1. Add input to `tests/fixtures/golden/inputs/`
2. Generate canonical JSON + hash via contract tooling or dev-tool canonicalizer
3. Add to `tests/fixtures/golden/fixtures/`
4. Update `tests/fixtures/golden/manifest.json`

## Verification

```bash
pytest tests/ -v
# Go parity (if seif-cli present):
cd ../seif-cli && go test ./tests/golden/...
```

## Review checklist

- [ ] Manifest index matches file count
- [ ] No accidental re-hash of frozen envelope vectors
- [ ] Spec section updated if wire shape changed
- [ ] Consumer CI SHA pin bumped in same PR
