# SEIF-ENVELOPE-v1

On-disk `.seif` file canonicalization — **FROZEN** per ratification.

## Authoritative spec

[`docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md`](../docs/SEIF-ENVELOPE-v1-CANONICALIZATION.md)

Umbrella ratified copy: [`../../docs/SEIF-ENVELOPE-v1-SPEC.md`](../../docs/SEIF-ENVELOPE-v1-SPEC.md)

## Reference implementation

```python
# src/seif_protocol_contract/envelope_v1.py
from seif_protocol_contract.envelope_v1 import envelope_fingerprint
```

Computes SCOPE_V3 fingerprint over the canonical envelope representation.

## Test vectors

12 fixtures in `tests/fixtures/envelope/` — inputs are `.seif` files; expected outputs in `fixtures/*.json`.

Run:

```bash
pytest tests/ -k envelope -v   # when envelope unit tests exist
python -m seif_protocol_contract.envelope_v1  # if CLI entry exists
```

## Key invariants

| Rule | Detail |
|------|--------|
| Key ordering | Lexicographic in canonical form |
| Volatile keys | Excluded from fingerprint |
| Unicode | NFC normalization |
| Classification | Affects visibility, not fingerprint algorithm |
| Decay-exempt | Optional boolean; absent vs true tested |

## Relationship to wire spec

Envelope v1 governs **on-disk** `.seif` files. HTTP wire shapes (sign, sync) are in `protocol-spec-v0.md` §4 and §11.

Log ingest canonicalization (transparency entries) is a separate envelope — see [`../../seif-log/docs/concepts/architecture.md`](../../seif-log/docs/concepts/architecture.md).

## Sibling envelope kinds

SEIF-ENVELOPE-v1 is the on-disk frame; specific body shapes use their own protocol ids and ship as separate contract modules. Current kinds in this repo:

| Protocol id | Module | Purpose |
|------|------|------|
| `SEIF-COHERENCE-REPORT-v1` | [`coherence_report_v1.py`](../../src/seif_protocol_contract/coherence_report_v1.py) | Engine-mediated signed audit-coherence report (canonical body for `engine_signature`). |
| `SEIF-INCLUSION-PROOF-v1` | [`inclusion_proof_v1.py`](../../src/seif_protocol_contract/inclusion_proof_v1.py) | Transparency-log RFC-6962 inclusion proof + STH. |
| `SEIF-DAMPING-STATE-v1` | [`damping_state_v1.py`](../../src/seif_protocol_contract/damping_state_v1.py) | Engine-emitted per-turn φ-damping state (s_t, d_t, c_t, γ_t, trigger). DRAFT — see `DESIGN-MEMO-2026-05-28-phi-damping-maas-wrapper-go.md` §§3.5, 11.3. Engine is sole writer; cross-language byte-equality mirror lives in `seif-cli/internal/damping/envelope.go`. |
