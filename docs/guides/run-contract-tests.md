# Run contract tests

## Install

```bash
cd seif-protocol-contract
pip install -e ".[dev]"
```

## Spec-meta (no server)

```bash
pytest tests/test_spec_meta.py -v
```

## Server slice (engine + log)

Requires a running implementation:

```bash
export SEIF_CONTRACT_BASE_URL=http://localhost:7331
export SEIF_CONTRACT_API_KEY="$(cat ~/.seif/api-keys/test-workspace.key)"
export SEIF_CONTRACT_SESSION_TOKEN="<oauth or magic-link token>"   # optional
export SEIF_CONTRACT_TEST_WORKSPACE="user/workspace-slug"

pytest tests/server/ -v
```

Auto-skip markers:

| Marker | Requires |
|--------|----------|
| `needs_api_key` | `SEIF_CONTRACT_API_KEY` |
| `needs_oauth` | `SEIF_CONTRACT_SESSION_TOKEN` |
| `needs_magic_link` | Magic-link token env |

Log proof tests may need `SEIF_LOG_URL` when testing log-specific routes separately.

## Client slice (CLI)

```bash
export SEIF_CLI_BIN=$(which seif)
pytest tests/client/cli/ -v
```

Auto-skip when `seif` not on PATH (`needs_cli` marker).

## Client slice (Skill)

```bash
export SEIF_SKILL_PATH=/path/to/seif-skills/SKILL.md
pytest tests/client/skill/ -v
```

## Consumer CI pattern

```yaml
# .github/workflows/contract-tests.yml (seif-engine example)
- run: pip install "seif-protocol-contract @ git+https://github.com/.../seif-protocol-contract.git@${CONTRACT_SHA}"
- run: pytest tests/server/ --base-url $ENGINE_URL
```

Pin SHA in consumer repo — do not float on `main`.

## Full suite

```bash
pytest tests/ -v
```

See also: [`../tests/README.md`](../tests/README.md)
