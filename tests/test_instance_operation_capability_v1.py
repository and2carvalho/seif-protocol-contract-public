"""Contract schema, vectors, and reference durable ledger tests for instance.lifecycle.operate (B2)."""

from __future__ import annotations

import hashlib
import json
import re
import sqlite3
import tempfile
import threading
from datetime import datetime
from pathlib import Path

from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "docs/schemas/instance-operation-capability-v1.schema.json"
VECTORS_PATH = ROOT / "docs/vectors/instance-operation-capability-v1.json"
RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$", re.IGNORECASE)
BOUND_FIELDS = ("decision_id", "request_id", "principal_id", "workspace_id", "target", "operation", "plan_digest")


def _is_rfc3339(value: object) -> bool:
    if not isinstance(value, str) or RFC3339.fullmatch(value) is None:
        return False
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value)
    except ValueError:
        return False
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return False
    hour, minute, second = map(int, re.search(r"[Tt](\d{2}):(\d{2}):(\d{2})", value).groups())
    if hour > 23 or minute > 59 or second > 59:
        return False
    offset = re.search(r"([+-])(\d{2}):(\d{2})$", value)
    return offset is None or (int(offset.group(2)) <= 23 and int(offset.group(3)) <= 59)


def _checker() -> FormatChecker:
    checker = FormatChecker()

    @checker.checks("date-time")
    def _dt(value: object) -> bool:
        return _is_rfc3339(value)

    return checker


def _instant(value: str) -> datetime:
    normalized = value.replace("t", "T").replace("z", "Z")
    return datetime.fromisoformat(normalized.replace("Z", "+00:00"))


def _evaluate(vector: dict) -> str:
    authority = vector["authority"]
    grant = vector["grant"]
    request = vector["request"]
    if not authority.get("available"):
        return "DENY"
    if (
        authority.get("principal", {}).get("kind") != "user"
        or authority.get("membership_status") != "active"
        or authority.get("grant_revoked")
    ):
        return "DENY"
    if not _is_rfc3339(authority.get("now")):
        return "DENY"
    session = authority.get("session")
    if (
        not isinstance(session, dict)
        or session.get("status") != "active"
        or session.get("principal_id") != authority.get("principal", {}).get("id")
        or not _is_rfc3339(session.get("expires_at"))
    ):
        return "DENY"
    now = _instant(authority["now"])
    if now >= _instant(session["expires_at"]):
        return "DENY"
    if grant is None:
        return "DENY"
    if (
        grant["capability"] != "instance.lifecycle.operate"
        or grant["principal"] != authority["principal"]
        or grant["workspace_id"] != request["workspace_id"]
        or grant["target"] != request["target"]
        or request["operation"] not in grant["operations"]
    ):
        return "DENY"
    if not _is_rfc3339(grant.get("issued_at")) or not _is_rfc3339(grant.get("expires_at")):
        return "DENY"
    issued_at = _instant(grant["issued_at"])
    expires_at = _instant(grant["expires_at"])
    if expires_at <= issued_at or now < issued_at or now >= expires_at:
        return "DENY"
    return "ALLOW"


def _make_decision(vector: dict, decision_id: str, outcome: str) -> dict:
    req = vector["request"]
    return {
        "schema": "seif.instance.operation-decision.v1",
        "decision_id": decision_id,
        "request_id": req["request_id"],
        "capability": "instance.lifecycle.operate",
        "outcome": outcome,
        "principal_id": vector["authority"]["principal"]["id"],
        "workspace_id": req["workspace_id"],
        "target": req["target"],
        "operation": req["operation"],
        "plan_digest": req["plan_digest"],
        "evaluated_at": vector["authority"]["now"],
        "one_use": True,
        "denial_code": None if outcome == "ALLOW" else "NOT_AUTHORIZED",
    }


def _binding_digest(binding: dict) -> str:
    return "sha256:" + hashlib.sha256(
        json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


class ReferenceLedger:
    """Reference durable one-use decision ledger mirroring workspace-file-capability-v1."""

    def __init__(self, db_path: Path | str) -> None:
        self.conn = sqlite3.connect(db_path, timeout=10, isolation_level=None)
        self.conn.executescript("""
            CREATE TABLE IF NOT EXISTS sessions (
                session_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL,
                status TEXT NOT NULL, expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS grants (
                grant_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL,
                workspace_id TEXT NOT NULL, target_id TEXT NOT NULL,
                operations_json TEXT NOT NULL, issued_at TEXT NOT NULL,
                expires_at TEXT NOT NULL, revoked INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS memberships (
                principal_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
                status TEXT NOT NULL, PRIMARY KEY (principal_id, workspace_id)
            );
            CREATE TABLE IF NOT EXISTS decisions (
                decision_id TEXT PRIMARY KEY, request_id TEXT NOT NULL,
                principal_id TEXT NOT NULL,
                binding_digest TEXT NOT NULL, binding_json TEXT NOT NULL,
                decision_json TEXT NOT NULL, state TEXT NOT NULL CHECK (state IN ('issued', 'consumed')),
                UNIQUE (principal_id, request_id)
            );
            CREATE TABLE IF NOT EXISTS receipts (
                decision_id TEXT PRIMARY KEY, receipt_json TEXT NOT NULL
            );
        """)

    def issue(self, vector: dict, decision_id: str) -> bool:
        if _evaluate(vector) != "ALLOW":
            return False
        auth, grant, req = vector["authority"], vector["grant"], vector["request"]
        sess = auth["session"]
        pid = auth["principal"]["id"]
        binding = {
            "decision_id": decision_id,
            "request_id": req["request_id"],
            "principal_id": pid,
            "session_id": sess["session_id"],
            "grant_id": grant["grant_id"],
            "workspace_id": req["workspace_id"],
            "target": req["target"],
            "operation": req["operation"],
            "plan_digest": req["plan_digest"],
            "evaluated_at": auth["now"],
        }
        decision = _make_decision(vector, decision_id, "ALLOW")
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            self.conn.execute("INSERT OR IGNORE INTO sessions VALUES (?, ?, ?, ?)", (sess["session_id"], sess["principal_id"], sess["status"], sess["expires_at"]))
            self.conn.execute("INSERT OR IGNORE INTO grants VALUES (?, ?, ?, ?, ?, ?, ?, ?)", (grant["grant_id"], pid, grant["workspace_id"], grant["target"]["id"], json.dumps(grant["operations"]), grant["issued_at"], grant["expires_at"], int(bool(auth.get("grant_revoked")))))
            self.conn.execute("INSERT OR IGNORE INTO memberships VALUES (?, ?, ?)", (pid, req["workspace_id"], auth["membership_status"]))
            self.conn.execute(
                "INSERT INTO decisions VALUES (?, ?, ?, ?, ?, ?, 'issued')",
                (decision_id, req["request_id"], pid, _binding_digest(binding), json.dumps(binding, sort_keys=True), json.dumps(decision, sort_keys=True)),
            )
            self.conn.commit()
            return True
        except sqlite3.IntegrityError:
            self.conn.rollback()
            return False

    def consume(self, decision_id: str, now: str) -> bool:
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                "SELECT binding_digest, binding_json, decision_json, state FROM decisions WHERE decision_id = ?",
                (decision_id,),
            ).fetchone()
            if row is None or row[3] != "issued":
                self.conn.rollback()
                return False
            stored_digest, binding_json, decision_json, _ = row
            binding = json.loads(binding_json)
            decision = json.loads(decision_json)
            if _binding_digest(binding) != stored_digest:
                self.conn.rollback()
                return False
            live = self.conn.execute(
                "SELECT s.status, s.expires_at, g.revoked, g.issued_at, g.expires_at, g.operations_json, m.status "
                "FROM sessions s JOIN grants g ON g.grant_id = ? "
                "AND g.principal_id = ? AND g.workspace_id = ? AND g.target_id = ? "
                "JOIN memberships m ON m.principal_id = ? AND m.workspace_id = ? "
                "WHERE s.session_id = ? AND s.principal_id = ?",
                (
                    binding["grant_id"], binding["principal_id"], binding["workspace_id"], binding["target"]["id"],
                    binding["principal_id"], binding["workspace_id"],
                    binding["session_id"], binding["principal_id"],
                ),
            ).fetchone()
            now_dt = _instant(now)
            if (
                live is None
                or live[0] != "active"
                or now_dt >= _instant(live[1])
                or live[2] != 0
                or not (_instant(live[3]) <= now_dt < _instant(live[4]))
                or binding["operation"] not in json.loads(live[5])
                or live[6] != "active"
                or any(decision.get(f) != binding.get(f) for f in BOUND_FIELDS)
            ):
                self.conn.rollback()
                return False
            changed = self.conn.execute(
                "UPDATE decisions SET state = 'consumed' WHERE decision_id = ? AND state = 'issued'",
                (decision_id,),
            ).rowcount
            if changed != 1:
                self.conn.rollback()
                return False
            self.conn.commit()
            return True
        except (sqlite3.Error, ValueError, TypeError):
            self.conn.rollback()
            return False

    def submit_receipt(self, receipt: dict) -> bool:
        schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
        rec_v = Draft202012Validator({**schema["$defs"]["receipt"], "$defs": schema["$defs"]}, format_checker=_checker())
        if not rec_v.is_valid(receipt):
            return False
        self.conn.execute("BEGIN IMMEDIATE")
        try:
            row = self.conn.execute(
                "SELECT decision_json, state FROM decisions WHERE decision_id = ?",
                (receipt["decision_id"],),
            ).fetchone()
            if row is None or row[1] != "consumed":
                self.conn.rollback()
                return False
            decision = json.loads(row[0])
            if any(receipt.get(f) != decision.get(f) for f in BOUND_FIELDS):
                self.conn.rollback()
                return False
            if _instant(receipt["completed_at"]) < _instant(decision["evaluated_at"]):
                self.conn.rollback()
                return False
            self.conn.execute("INSERT INTO receipts VALUES (?, ?)", (receipt["decision_id"], json.dumps(receipt, sort_keys=True)))
            self.conn.commit()
            return True
        except (sqlite3.IntegrityError, ValueError, TypeError):
            self.conn.rollback()
            return False

    def close(self) -> None:
        self.conn.close()


def test_schema_and_vectors():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    Draft202012Validator.check_schema(schema)
    checker = _checker()
    top = Draft202012Validator(schema, format_checker=checker)
    grant_v = Draft202012Validator({**schema["$defs"]["grant"], "$defs": schema["$defs"]}, format_checker=checker)
    req_v = Draft202012Validator({**schema["$defs"]["request"], "$defs": schema["$defs"]}, format_checker=checker)
    dec_v = Draft202012Validator({**schema["$defs"]["decision"], "$defs": schema["$defs"]}, format_checker=checker)
    cons_req_v = Draft202012Validator({**schema["$defs"]["consume_request"], "$defs": schema["$defs"]})
    cons_res_v = Draft202012Validator({**schema["$defs"]["consume_response"], "$defs": schema["$defs"]}, format_checker=checker)
    rec_v = Draft202012Validator({**schema["$defs"]["receipt"], "$defs": schema["$defs"]}, format_checker=checker)

    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    assert len(vectors) == 16
    assert len({v["id"] for v in vectors}) == len(vectors)
    assert len({v["request"]["request_id"] for v in vectors}) == len(vectors)

    for vector in vectors:
        req = vector["request"]
        assert req_v.is_valid(req) and top.is_valid(req), vector["id"]
        if vector["grant"] is not None:
            expected_valid = vector.get("grant_schema_valid", True)
            assert grant_v.is_valid(vector["grant"]) is expected_valid, vector["id"]
            assert top.is_valid(vector["grant"]) is expected_valid, vector["id"]

        outcome = _evaluate(vector)
        assert outcome == vector["outcome"], vector["id"]
        decision = _make_decision(vector, "decision-" + vector["id"], outcome)
        assert dec_v.is_valid(decision) and top.is_valid(decision), vector["id"]
        assert "grant_id" not in decision

        cons_req = {"schema": "seif.instance.operation-decision-consume.v1", "decision_id": decision["decision_id"]}
        assert cons_req_v.is_valid(cons_req) and top.is_valid(cons_req)
        assert not cons_req_v.is_valid({**cons_req, "workspace_id": req["workspace_id"]})

        cons_res = {
            "schema": "seif.instance.operation-decision-consume-result.v1",
            "decision_id": decision["decision_id"],
            "outcome": outcome,
            "consumed_at": decision["evaluated_at"],
            "denial_code": None if outcome == "ALLOW" else "NOT_AUTHORIZED",
        }
        assert cons_res_v.is_valid(cons_res) and top.is_valid(cons_res)

        if outcome == "ALLOW":
            receipt = vector["receipt"]
            assert receipt is not None
            assert rec_v.is_valid(receipt) and top.is_valid(receipt), vector["id"]
            # Exact binding between decision and receipt.
            for field in BOUND_FIELDS:
                assert receipt[field] == decision[field], (vector["id"], field)
        else:
            assert vector["receipt"] is None


def test_negative_schema_constraints():
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    checker = _checker()
    grant_v = Draft202012Validator({**schema["$defs"]["grant"], "$defs": schema["$defs"]}, format_checker=checker)
    req_v = Draft202012Validator({**schema["$defs"]["request"], "$defs": schema["$defs"]}, format_checker=checker)
    dec_v = Draft202012Validator({**schema["$defs"]["decision"], "$defs": schema["$defs"]}, format_checker=checker)
    rec_v = Draft202012Validator({**schema["$defs"]["receipt"], "$defs": schema["$defs"]}, format_checker=checker)

    valid_req = {
        "schema": "seif.instance.operation-decision-request.v1",
        "request_id": "r1",
        "workspace_id": "ws1",
        "target": {"type": "instance", "id": "i1"},
        "operation": "materialize",
        "plan_digest": "sha256:" + "a" * 64,
    }
    assert req_v.is_valid(valid_req)
    for bad in (
        {**valid_req, "principal_id": "user-1"},
        {**valid_req, "role": "admin"},
        {**valid_req, "path": "a/b"},
        {**valid_req, "root_path": "/srv/x"},
        {**valid_req, "operation": "destroy"},
        {**valid_req, "plan_digest": "sha256:" + "A" * 64},
        {**valid_req, "plan_digest": "sha256:" + "a" * 64 + "\n"},
        {**valid_req, "request_id": "bad\nid"},
        {**valid_req, "request_id": "bad\x00id"},
        {**valid_req, "target": {"type": "project", "id": "p1"}},
    ):
        assert not req_v.is_valid(bad), bad

    valid_grant = {
        "schema": "seif.instance.operation-capability.v1",
        "grant_id": "g1",
        "capability": "instance.lifecycle.operate",
        "principal": {"kind": "user", "id": "u1", "issuer": "seif-engine"},
        "workspace_id": "ws1",
        "target": {"type": "instance", "id": "i1"},
        "operations": ["materialize"],
        "issued_at": "2026-12-25T11:00:00Z",
        "expires_at": "2026-12-25T14:00:00Z",
        "source": {"ref": "p1", "pointer": "/g/0"},
    }
    assert grant_v.is_valid(valid_grant)
    assert not grant_v.is_valid({**valid_grant, "operations": []})
    assert not grant_v.is_valid({**valid_grant, "operations": ["materialize", "materialize"]})

    valid_deny = _make_decision({"request": valid_req, "authority": {"principal": {"id": "u1"}, "now": "2026-12-25T12:00:00Z"}}, "d1", "DENY")
    valid_allow = _make_decision({"request": valid_req, "authority": {"principal": {"id": "u1"}, "now": "2026-12-25T12:00:00Z"}}, "d2", "ALLOW")
    assert dec_v.is_valid(valid_deny) and dec_v.is_valid(valid_allow)
    assert not dec_v.is_valid({**valid_deny, "denial_code": None})
    assert not dec_v.is_valid({**valid_allow, "denial_code": "NOT_AUTHORIZED"})
    assert not dec_v.is_valid({**valid_allow, "one_use": False})
    assert not dec_v.is_valid({**valid_allow, "grant_id": "g1"})

    base_rec = {
        "schema": "seif.instance.operation-receipt.v1",
        "decision_id": "d2",
        "request_id": "r1",
        "principal_id": "u1",
        "workspace_id": "ws1",
        "target": {"type": "instance", "id": "i1"},
        "operation": "materialize",
        "plan_digest": "sha256:" + "a" * 64,
        "completed_at": "2026-12-25T12:00:00Z",
    }
    assert rec_v.is_valid({**base_rec, "effect_status": "succeeded", "result_digest": "sha256:" + "b" * 64})
    assert not rec_v.is_valid({**base_rec, "effect_status": "succeeded", "result_digest": None})
    assert not rec_v.is_valid({**base_rec, "effect_status": "succeeded"})
    assert rec_v.is_valid({**base_rec, "effect_status": "failed", "result_digest": None})
    assert not rec_v.is_valid({**base_rec, "effect_status": "failed", "result_digest": "sha256:" + "b" * 64})
    assert not rec_v.is_valid({**base_rec, "effect_status": "failed", "result_digest": None, "extra": 1})


def test_one_use_consume_reopen_and_request_id_uniqueness():
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    allow = next(v for v in vectors if v["id"] == "IO-001")
    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "ledger.sqlite"
        a = ReferenceLedger(db)
        assert a.issue(allow, "decision-IO-001")
        # Duplicate request_id cannot issue a second decision.
        assert not a.issue(allow, "decision-IO-001-dup")
        assert a.consume("decision-IO-001", allow["authority"]["now"])
        a.close()
        # Reopening the durable ledger does not restore the consumed decision.
        b = ReferenceLedger(db)
        assert not b.consume("decision-IO-001", allow["authority"]["now"])
        b.close()


def test_atomic_concurrent_consume():
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    allow = next(v for v in vectors if v["id"] == "IO-001")
    with tempfile.TemporaryDirectory() as td:
        db = Path(td) / "ledger.sqlite"
        issuer = ReferenceLedger(db)
        assert issuer.issue(allow, "decision-race")
        issuer.close()
        barrier = threading.Barrier(2)
        results: list[bool] = []

        def worker() -> None:
            ledger = ReferenceLedger(db)
            barrier.wait()
            results.append(ledger.consume("decision-race", allow["authority"]["now"]))
            ledger.close()

        threads = [threading.Thread(target=worker) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join(timeout=10)
        assert sorted(results) == [False, True]


def test_failed_effect_keeps_consumed_and_receipt_binding_is_enforced():
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    allow = next(v for v in vectors if v["id"] == "IO-002")
    with tempfile.TemporaryDirectory() as td:
        ledger = ReferenceLedger(Path(td) / "ledger.sqlite")
        assert ledger.issue(allow, "decision-IO-002")
        # Receipt before consume is rejected.
        assert not ledger.submit_receipt(allow["receipt"])
        assert ledger.consume("decision-IO-002", allow["authority"]["now"])
        # Failed effect does not restore the decision.
        assert not ledger.consume("decision-IO-002", allow["authority"]["now"])
        # Mismatched bindings (all remaining bound fields) and backdated receipt are rejected.
        for bad in (
            {**allow["receipt"], "request_id": "other-request"},
            {**allow["receipt"], "workspace_id": "other-ws"},
            {**allow["receipt"], "target": {"type": "instance", "id": "other-inst"}},
            {**allow["receipt"], "plan_digest": "sha256:" + "9" * 64},
            {**allow["receipt"], "principal_id": "other-user"},
            {**allow["receipt"], "operation": "materialize"},
            {**allow["receipt"], "completed_at": "2026-12-25T11:59:59Z"},
        ):
            assert not ledger.submit_receipt(bad), bad
        assert ledger.submit_receipt(allow["receipt"])
        # Duplicate receipt is rejected.
        assert not ledger.submit_receipt(allow["receipt"])
        ledger.close()


def test_consume_rechecks_live_authority():
    vectors = json.loads(VECTORS_PATH.read_text(encoding="utf-8"))
    allow = next(v for v in vectors if v["id"] == "IO-001")
    for mutation, now in (
        (lambda l: l.conn.execute("UPDATE grants SET revoked = 1"), allow["authority"]["now"]),
        (lambda l: l.conn.execute("UPDATE sessions SET status = 'revoked'"), allow["authority"]["now"]),
        (lambda l: l.conn.execute("UPDATE memberships SET status = 'revoked'"), allow["authority"]["now"]),
        (lambda l: l.conn.execute("UPDATE grants SET operations_json = '[\"render-compose\"]'"), allow["authority"]["now"]),
        (lambda l: None, "2026-12-25T13:00:00Z"),  # session expired (exclusive)
        (lambda l: None, "2026-12-25T14:00:00Z"),  # grant expired (exclusive)
        (lambda l: None, "2026-12-25T10:59:59Z"),  # before grant issued_at
    ):
        with tempfile.TemporaryDirectory() as td:
            ledger = ReferenceLedger(Path(td) / "ledger.sqlite")
            assert ledger.issue(allow, "decision-IO-001")
            mutation(ledger)
            assert not ledger.consume("decision-IO-001", now), now
            ledger.close()
