# SEIF-ENVELOPE-v1 — SCOPE_V3 Canonicalization Spec

> **Status:** FROZEN (golden corpus `envelope-v1` / `spec_version: envelope-v1`)  
> **Reference implementation:** `src/seif_protocol_contract/envelope_v1.py`  
> **Scope identifier:** `SCOPE_V3` = `envelope_frontmatter_plus_json_body_excluding_volatile`  
> **Audience:** Go (`seif-cli`), Python (`seif`), and any consumer that must produce byte-identical envelope fingerprints.

This document is the cross-language contract for computing the SHA-256 fingerprint of a SEIF-ENVELOPE-v1 artifact. It is derived from the live Python reference; the golden corpus in `tests/fixtures/envelope/` is the immutability gate.

---

## 1. Fingerprint definition

```
fingerprint = SHA256(canonical_envelope_bytes).hexdigest()   # 64 lowercase hex chars
```

`canonical_envelope_bytes` is **UTF-8** bytes of:

```
<frontmatter_yaml>\n---\n<body_json>
```

**Not** the on-disk `.seif` wrapper. The outer opening `---\n` and trailing newline after the JSON body belong to `emit_envelope()` file format only; they are **excluded** from the hash input.

---

## 2. Preprocessing (before emit)

Given input `(frontmatter, body)`:

### 2.1 Body — strip routing keys

Remove every key in `ROUTING_BODY_KEYS` from a copy of `body` before serialization:

| Key |
|-----|
| `_instruction` |
| `protocol` |
| `classification` |
| `module_id` |
| `cycle_id` |
| `pending_id` |
| `decay_exempt` |
| `schema` |
| `integrity_hash` |
| `key_fingerprint` |
| `signature` |
| `fingerprint` |

### 2.2 Frontmatter — strip volatile keys (hash only)

When `for_hash=True`, remove every key in `VOLATILE_FRONTMATTER_KEYS` from a copy of `frontmatter`:

| Key |
|-----|
| `integrity_hash` |
| `key_fingerprint` |
| `signature` |
| `fingerprint` |
| `generated_at` |

Volatile keys may appear in the on-disk artifact; they must not affect the fingerprint.

---

## 3. Frontmatter YAML emission

Emit a **minimal subset YAML** (not full YAML 1.2). Only scalar values and block literals are supported in the reference parser.

### 3.1 Key ordering

1. Keys present in `FRONTMATTER_KEY_ORDER`, in this fixed order:

   ```
   protocol, module_id, cycle_id, pending_id, classification,
   decay_exempt, instruction, generated_at, integrity_hash,
   key_fingerprint, signature
   ```

2. Any additional keys not in that list, appended in **UTF-8 lexicographic (ASCIIbetical) sort** of key names.

### 3.2 Value encoding

| Python type | YAML emission |
|-------------|---------------|
| `bool` | lowercase `true` or `false` (no quotes) |
| `str` with `\n` | block literal (see §3.3) |
| `str` otherwise | §3.4 quoting rules |
| `dict` | `json.dumps(val, ensure_ascii=False)` on same line after `: ` |
| other | `str(val)` on same line after `: ` |

### 3.3 Block literal (multiline strings)

When a string value contains `\n`:

```yaml
instruction: |
 first line content
 second line content
```

Rules:

- Header line: `{key}: |`
- Each content line: one leading ASCII space, then the line text (no trailing newline on the block header line).
- Join source lines on `\n`; strip one trailing `\n` from the block content before splitting (`rstrip("\n")`).
- Empty lines in the source become lines containing only the indent space.

### 3.4 `_yaml_quote` (scalar strings)

For single-line strings, choose representation in this order:

1. **Block literal** — if `\n` in string (§3.3).
2. **Unquoted plain scalar** — if the entire string matches `^[a-zA-Z0-9_./@-]+$`.
3. **Double-quoted scalar** — escape `\` → `\\` and `"` → `\"`, wrap in `"..."`.
4. **JSON string fallback** — if the string starts with `{`, `[`, or `"`, use `json.dumps(s, ensure_ascii=False)` (JSON escaping rules).

Additionally, if step 1 would apply (`\n` present), block literal takes precedence over all others.

---

## 4. JSON body emission

Serialize the cleaned body object with Python-compatible settings (Go must match byte-for-byte):

```python
json.dumps(body, separators=(",", ":"), sort_keys=True, ensure_ascii=False)
```

| Rule | Value |
|------|-------|
| Key order | sorted lexicographically (UTF-8 / Unicode code point order matches Python 3 `sort_keys=True`) |
| Separators | `,` between elements, `:` between key and value — **no spaces** |
| ASCII | `ensure_ascii=False` — non-ASCII UTF-8 code units appear literally in output |
| Numbers | JSON number grammar (no trailing `.0` artifacts beyond what Python emits for the input types) |

Nested objects and arrays recurse with the same rules.

---

## 5. Required frontmatter (validation)

Valid envelopes must include `protocol`, `classification`, and `instruction` in frontmatter. Golden corpus inputs are all valid envelopes; fingerprint computation itself does not re-validate beyond what the reference `calculate_envelope_fingerprint` accepts.

---

## 6. Golden corpus layout

```
tests/fixtures/envelope/
  manifest.json              # corpus metadata + fixture list
  fixtures/
    NNN-slug.json            # per-vector metadata + expected.canonical_hash
  inputs/
    NNN-slug.seif            # on-disk envelope input (full --- wrapper)
```

### 6.1 `manifest.json`

| Field | Description |
|-------|-------------|
| `spec_version` | `"envelope-v1"` — bump when canonical rules change |
| `scope` | `"SCOPE_V3"` |
| `reference_module` | `"seif_protocol_contract.envelope_v1"` |
| `generated_at` | ISO-8601 UTC timestamp (excluded from immutability byte-compare) |
| `fixtures` | Ordered list of fixture JSON filenames |

### 6.2 Per-fixture JSON

```json
{
  "name": "001-minimal-public",
  "description": "...",
  "input_file": "001-minimal-public.seif",
  "expected": {
    "scope": "SCOPE_V3",
    "canonical_hash": "<64 hex lowercase>"
  }
}
```

Go consumers load `manifest.json`, iterate `fixtures`, read each `inputs/{input_file}`, parse envelope, compute canonical bytes per this spec, assert `SHA256 == expected.canonical_hash`.

### 6.3 Immutability

Once landed on main, fixture bytes are immutable. To change canonical rules:

1. Bump `manifest.spec_version`.
2. Regenerate all fixtures via `scripts/generate-envelope-golden-corpus.py`.
3. Ensure `tests/test_envelope_golden_corpus_reproducibility.py` passes.

---

## 7. Relationship to evidence-frame corpus

`tests/fixtures/golden/` targets **SEIF-EVIDENCE-v1** provenance frames (`spec_version: v0`, Wedge A). It uses JCS + Ed25519 signing — a **different** algorithm and scope. Do not use evidence golden vectors for envelope fingerprint parity.

---

## 8. Fixture coverage matrix (envelope-v1)

| ID | Focus |
|----|-------|
| 001 | Minimal required fields, empty body, PUBLIC |
| 002 | Minimal, INTERNAL |
| 003 | ASCII payload in body |
| 004 | Emoji (multi-byte UTF-8) |
| 005 | CJK scripts |
| 006 | Portuguese diacritics |
| 007 | Multiline `instruction` (block literal `\|`) |
| 008 | Deeply nested JSON body |
| 009 | Frontmatter keys out of order + volatile fields present |
| 010 | CONFIDENTIAL classification |
| 011 | `decay_exempt: true` |
| 012 | `decay_exempt` absent |
