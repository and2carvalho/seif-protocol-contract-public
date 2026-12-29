#!/usr/bin/env python3
"""Generate the SEIF-COHERENCE-REPORT-v1 golden parity corpus.

Reference module (source of truth):
    src/seif_protocol_contract/coherence_report_v1.py

Schema:
    docs/schemas/SEIF-COHERENCE-REPORT-v1.json

Layout:
    tests/fixtures/coherence_report/manifest.json
    tests/fixtures/coherence_report/fixtures/<NNN>-<slug>.json   (input body + expected hash)

Each fixture's expected ``canonical_hash`` is the sha256 hex of the body's
canonical bytes (sorted keys, no whitespace, UTF-8) MINUS ``engine_signature``
and ``transparency_log`` keys. Cross-language consumers (Python + Go) verify
parity by reproducing the same hash from the same input body.
"""
from __future__ import annotations

import json
import sys
from datetime import datetime, timezone
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO_ROOT / "src"))

from seif_protocol_contract.coherence_report_v1 import (  # noqa: E402
    PROTOCOL_ID,
    canonical_hash,
)

CORPUS_DIR = REPO_ROOT / "tests" / "fixtures" / "coherence_report"
FIXTURES_DIR = CORPUS_DIR / "fixtures"

SPEC_VERSION = "coherence-report-v1"
SCOPE = "signed_body_excluding_engine_signature_and_transparency_log"


_FIXED_AS_OF = "2026-05-26T14:00:00+00:00"
_FIXED_ENGINE_VERSION = "fixture-v1"


def _result_block(violations: list[dict], memos_total: int, memos_grounded: int) -> dict:
    counts = {"HIGH": 0, "MEDIUM": 0, "REVIEW": 0, "LOW": 0}
    for v in violations:
        sev = v.get("severity", "LOW")
        if sev in counts:
            counts[sev] += 1
    return {
        "ok": counts["HIGH"] == 0,
        "memos_total": memos_total,
        "memos_grounded": memos_grounded,
        "missing_invariants": [
            v["memo"] for v in violations
            if v["rule"] == "dangling-reference" and "invariant" in (v["evidence"] or "")
        ],
        "dangling_dependencies": [
            v["memo"] for v in violations
            if v["rule"] == "dangling-reference" and "memo" in (v["evidence"] or "")
        ],
        "duplicate_open_locks": [],
        "violations": violations,
        "counts": counts,
    }


_CASES: list[dict] = [
    {
        "slug": "001-workspace-clean-no-findings",
        "description": "Workspace scope, zero findings, ok=true.",
        "body": {
            "protocol": PROTOCOL_ID,
            "scope": "workspace",
            "workspace_id": "ws-fixture-001",
            "as_of": _FIXED_AS_OF,
            "engine_version": _FIXED_ENGINE_VERSION,
            "ceiling": "INTERNAL",
            "audit_result": _result_block([], memos_total=5, memos_grounded=5),
            "supporting_evidence": {
                "memo_hashes": {
                    "DESIGN-MEMO-a.md": "a" * 64,
                    "DESIGN-MEMO-b.md": "b" * 64,
                },
                "pir_hash": "c" * 64,
                "graph_hash": "d" * 64,
            },
        },
    },
    {
        "slug": "002-workspace-dangling-reference",
        "description": "One MEDIUM finding (dangling invariant reference).",
        "body": {
            "protocol": PROTOCOL_ID,
            "scope": "workspace",
            "workspace_id": "ws-fixture-002",
            "as_of": _FIXED_AS_OF,
            "engine_version": _FIXED_ENGINE_VERSION,
            "ceiling": "INTERNAL",
            "audit_result": _result_block(
                [{
                    "memo": "DESIGN-MEMO-b.md",
                    "severity": "MEDIUM",
                    "rule": "dangling-reference",
                    "evidence": "constrained_by references unknown invariant 'INV-MISSING'",
                }],
                memos_total=4, memos_grounded=4,
            ),
        },
    },
    {
        "slug": "003-workspace-mixed-severity",
        "description": "HIGH + MEDIUM + LOW findings; ok=false.",
        "body": {
            "protocol": PROTOCOL_ID,
            "scope": "workspace",
            "workspace_id": "ws-fixture-003",
            "as_of": _FIXED_AS_OF,
            "engine_version": _FIXED_ENGINE_VERSION,
            "ceiling": "INTERNAL",
            "audit_result": _result_block(
                [
                    {
                        "memo": "DESIGN-MEMO-x.md",
                        "severity": "HIGH",
                        "rule": "superseded-reference",
                        "evidence": "depends_on a SUPERSEDED node",
                    },
                    {
                        "memo": "DESIGN-MEMO-y.md",
                        "severity": "MEDIUM",
                        "rule": "stale-grounding",
                        "evidence": "invariant changed after as_of; re-validate",
                    },
                    {
                        "memo": "DESIGN-MEMO-z.md",
                        "severity": "LOW",
                        "rule": "missing-grounding",
                        "evidence": "GROUNDED but constrained_by empty",
                    },
                ],
                memos_total=10, memos_grounded=8,
            ),
        },
    },
    {
        "slug": "004-error-response-422-scope-invalid",
        "description": "Error response shape for malformed scope (HTTP 422).",
        "body": {
            "protocol": "SEIF-ERROR-v1",
            "scope": "error",
            "workspace_id": "ws-fixture-004",
            "as_of": _FIXED_AS_OF,
            "engine_version": _FIXED_ENGINE_VERSION,
            "audit_result": {
                "ok": False,
                "memos_total": 0,
                "memos_grounded": 0,
                "violations": [],
                "counts": {"HIGH": 0, "MEDIUM": 0, "REVIEW": 0, "LOW": 0},
            },
            "error": {
                "code": "scope_invalid",
                "message": "unknown scope ref 'bogus-no-prefix'",
                "request_id": "req-fixture-004",
            },
        },
    },
]


def main() -> int:
    FIXTURES_DIR.mkdir(parents=True, exist_ok=True)
    fixture_names: list[str] = []

    for case in _CASES:
        slug = case["slug"]
        body = case["body"]
        chash = canonical_hash(body)
        fixture_doc = {
            "name": slug,
            "description": case["description"],
            "scope": SCOPE,
            "input_body": body,
            "expected": {
                "canonical_hash": chash,
                "protocol": body.get("protocol"),
            },
        }
        fixture_path = FIXTURES_DIR / f"{slug}.json"
        fixture_path.write_text(
            json.dumps(fixture_doc, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        fixture_names.append(fixture_path.name)
        print(f"  {slug}: {chash}")

    manifest = {
        "spec_version": SPEC_VERSION,
        "scope": SCOPE,
        "protocol_id": PROTOCOL_ID,
        "schema_id": "https://seifprotocol.com/schemas/SEIF-COHERENCE-REPORT-v1.json",
        "reference_module": "seif_protocol_contract.coherence_report_v1",
        "generated_at": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "fixtures": sorted(fixture_names),
    }
    (CORPUS_DIR / "manifest.json").write_text(
        json.dumps(manifest, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(f"\nWrote {len(fixture_names)} fixtures to {CORPUS_DIR}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
