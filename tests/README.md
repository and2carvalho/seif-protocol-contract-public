# Contract tests

> v0 skeleton landed in Phase A weeks 2-3. Server-side tests cover /v1/sign, /v1/{user}/{workspace}/evidence, /v1/auth/* (D2 hybrid), /v1/log/proof, /v1/quota, /v1/workspaces, plus spec-meta tests. Client-side skeleton (CLI + Skill) landed in s103; trace fixtures + recording HTTP server fill in alongside D5 CLI verbs.

## What's here today

```
tests/
├── README.md                          # this file
├── conftest.py                        # session config + http fixture + assertion helpers
├── test_spec_meta.py                  # validates the spec markdown's structural invariants
├── server/                            # tests targeting a running SEIF server
│   ├── test_auth.py                   # /v1/auth/* — D2 OAuth + magic-link + api-keys (§3)
│   ├── test_sign.py                   # /v1/sign — wedge endpoint (§4.1)
│   ├── test_evidence.py               # /v1/{user}/{workspace}/evidence/* — read + legacy redirect (§4.2)
│   ├── test_log_proof.py              # /v1/log/proof/{entry_id} — D9-C cache-backed CT (§5)
│   ├── test_quota.py                  # /v1/quota/* + rate-limit headers — D7 enforce (§6)
│   └── test_workspace.py              # workspace creation + slug uniqueness — amendment-002 (§7)
├── client/                            # tests targeting clients (CLI, Skill, vscode-ext)
│   ├── conftest.py                    # CLI bin / SKILL.md fixtures + auto-skip marks
│   ├── cli/                           # tests subprocessing the `seif` CLI
│   │   ├── test_seif_cli_invocation.py   # version/help + D5 verb surface
│   │   ├── test_seif_sign_emission.py    # POST /v1/sign emission contract
│   │   └── test_seif_verify_emission.py  # GET .../evidence/{id} emission contract
│   └── skill/                         # tests on seif-skills SKILL.md contract
│       ├── test_skill_md_invariants.py   # front-matter, endpoint refs, size budget
│       └── test_skill_emission.py        # spec-derivation + recorded-trace contracts
└── fixtures/                          # (placeholder for evidence/identity/trace fixtures)
```

Pending (later commits, this phase):

```
tests/
└── client/
    ├── cli/                           # recording-HTTP fixture (wire in once D5 verbs land)
    ├── skill/                         # tests/client/fixtures/skill-sign-trace.json
    └── extension/                     # vscode-extension HTTP client tests (Phase B)
```

## Running

```bash
# install dev deps
pip install -e ".[dev]"

# spec-meta tests run with no server (validate markdown invariants)
pytest tests/test_spec_meta.py

# full suite needs a SEIF server reachable (engine + auth tokens):
export SEIF_CONTRACT_BASE_URL=http://localhost:7331
export SEIF_CONTRACT_API_KEY="$(cat ~/.seif/api-keys/test-workspace.key)"
export SEIF_CONTRACT_SESSION_TOKEN="$(seif auth print-session-token)"   # or copy from browser
export SEIF_CONTRACT_TEST_WORKSPACE="and2carvalho/contract-tests"
pytest tests/server/
```

Tests marked with `@pytest.mark.needs_api_key`, `needs_oauth`, or `needs_magic_link` auto-skip if the corresponding env is absent (see `conftest.py`).

### Client-side tests

```bash
# CLI tests (auto-skip when `seif` not on PATH)
export SEIF_CLI_BIN=$(which seif)
pytest tests/client/cli/

# Skill tests (auto-skip when SKILL.md path unset)
export SEIF_SKILL_PATH=/path/to/seif-skills/SKILL.md
pytest tests/client/skill/
```

Tests marked `@pytest.mark.needs_cli` / `needs_skill` auto-skip when their preconditions fail (see `tests/client/conftest.py`). Many emission tests currently xfail because the recording HTTP fixture lands in a follow-up commit alongside D5 CLI verb scaffolding.

## How tests are wired into consumer CI (Phase A week 2-3)

Each consumer repo (`seif/`, `seif-engine/`, `seif-skills/`) pins a `seif-protocol-contract` commit SHA in its `pyproject.toml`, then runs:

```yaml
# .github/workflows/contract.yml
- run: pip install "seif-protocol-contract @ git+https://github.com/and2carvalho/seif-protocol-contract-public.git@<sha>"
- run: pytest --pyargs seif_protocol_contract.tests
```

Consumer CI integration patches (in each consumer repo) follow as a separate deliverable per `.seif/cycles/s102-phase-a-foundation-OPEN.seif`.

