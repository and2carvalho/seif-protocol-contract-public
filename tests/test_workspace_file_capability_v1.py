"""Contract schema and executable decision vectors for workspace.file.write."""

import errno
import hashlib
import json
import os
import re
import sqlite3
import stat
import tempfile
import threading
from datetime import datetime
from pathlib import Path

import pytest
from jsonschema import Draft202012Validator, FormatChecker

ROOT = Path(__file__).resolve().parents[1]
SCHEMA_PATH = ROOT / "docs/schemas/workspace-file-capability-v1.schema.json"
VECTORS_PATH = ROOT / "docs/vectors/workspace-file-capability-v1.json"
RFC3339 = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?(?:Z|[+-]\d{2}:\d{2})$", re.IGNORECASE)


def is_rfc3339(value):
    if not isinstance(value, str) or RFC3339.fullmatch(value) is None:
        return False
    try:
        parsed = datetime.fromisoformat(value[:-1] + "+00:00" if value.endswith(("Z", "z")) else value)
    except ValueError:
        return False
    if parsed.tzinfo is None or parsed.utcoffset() is None:
        return False
    # datetime.fromisoformat accepts 24:00 and other extensions beyond RFC 3339.
    hour, minute, second = map(int, re.search(r"[Tt](\d{2}):(\d{2}):(\d{2})", value).groups())
    if hour > 23 or minute > 59 or second > 59:
        return False
    offset = re.search(r"([+-])(\d{2}):(\d{2})$", value)
    return offset is None or (int(offset.group(2)) <= 23 and int(offset.group(3)) <= 59)


def format_checker():
    checker = FormatChecker()

    @checker.checks("date-time")
    def _date_time(value):
        return is_rfc3339(value)

    return checker


def instant(value):
    normalized = value.replace("t", "T").replace("z", "Z")
    return datetime.fromisoformat(normalized.replace("Z", "+00:00"))


def safe_relative_path(path):
    if not isinstance(path, str) or not path or len(path) > 512 or "\\" in path or path.startswith("/"):
        return False
    if any(ord(ch) < 32 or ord(ch) == 127 or ch in "\u2028\u2029" for ch in path):
        return False
    segments = path.split("/")
    return all(segment not in ("", ".", "..") for segment in segments)


def _open_dir_nofollow(parent_fd, name, *, create=False):
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
    if create:
        try:
            os.mkdir(name, 0o755, dir_fd=parent_fd)
        except FileExistsError:
            pass
    try:
        return os.open(name, flags, dir_fd=parent_fd)
    except OSError as exc:
        if exc.errno in (errno.ELOOP, errno.ENOTDIR):
            raise ValueError("symlink traversal") from exc
        raise


def _read_fd_bytes(fd):
    chunks = []
    while True:
        chunk = os.read(fd, 65536)
        if not chunk:
            break
        chunks.append(chunk)
    return b"".join(chunks)


def apply_file_effect(root, request, content=b"written by reference Editor"):
    """Reference Editor writer used to build receipts from the effect's actual result."""
    if not safe_relative_path(request["path"]):
        raise ValueError("unsafe relative path")
    root_path = Path(root).resolve()
    segments = request["path"].split("/")
    operation = request["operation"]
    open_fds = []
    try:
        cur_fd = os.open(root_path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        open_fds.append(cur_fd)
        for segment in segments[:-1]:
            cur_fd = _open_dir_nofollow(cur_fd, segment, create=(operation == "create"))
            open_fds.append(cur_fd)
        leaf = segments[-1]
        if operation == "create":
            try:
                write_fd = os.open(leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o644, dir_fd=cur_fd)
            except OSError as exc:
                if exc.errno == errno.ELOOP:
                    raise ValueError("symlink traversal") from exc
                if exc.errno == errno.EEXIST:
                    st = os.lstat(leaf, dir_fd=cur_fd)
                    if stat.S_ISLNK(st.st_mode):
                        raise ValueError("symlink traversal") from exc
                raise
            open_fds.append(write_fd)
            os.write(write_fd, content)
            os.fsync(write_fd)
            read_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=cur_fd)
            open_fds.append(read_fd)
            return "sha256:" + hashlib.sha256(_read_fd_bytes(read_fd)).hexdigest()

        try:
            read_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=cur_fd)
        except OSError as exc:
            if exc.errno == errno.ELOOP:
                raise ValueError("symlink traversal") from exc
            raise
        open_fds.append(read_fd)
        current_revision = "sha256:" + hashlib.sha256(_read_fd_bytes(read_fd)).hexdigest()
        if current_revision != request.get("expected_revision"):
            raise ValueError("stale revision")
        if operation == "update":
            write_fd = os.open(leaf, os.O_WRONLY | os.O_TRUNC | os.O_NOFOLLOW, dir_fd=cur_fd)
            open_fds.append(write_fd)
            os.write(write_fd, content)
            os.fsync(write_fd)
            verify_fd = os.open(leaf, os.O_RDONLY | os.O_NOFOLLOW, dir_fd=cur_fd)
            open_fds.append(verify_fd)
            return "sha256:" + hashlib.sha256(_read_fd_bytes(verify_fd)).hexdigest()
        st = os.lstat(leaf, dir_fd=cur_fd)
        if stat.S_ISLNK(st.st_mode):
            raise ValueError("symlink traversal")
        os.unlink(leaf, dir_fd=cur_fd)
        return None
    finally:
        for fd in reversed(open_fds):
            os.close(fd)


def evaluate(vector):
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
    if not is_rfc3339(authority.get("now")):
        return "DENY"
    session = authority.get("session")
    if not isinstance(session, dict) or session.get("status") != "active" or session.get("principal_id") != authority.get("principal", {}).get("id"):
        return "DENY"
    if not is_rfc3339(session.get("expires_at")):
        return "DENY"
    try:
        if instant(authority["now"]) >= instant(session["expires_at"]):
            return "DENY"
    except (TypeError, ValueError):
        return "DENY"
    if grant is None or authority.get("consumed_decision_id") == "decision-" + vector["id"]:
        return "DENY"
    if grant["capability"] != "workspace.file.write":
        return "DENY"
    if grant["principal"] != authority["principal"]:
        return "DENY"
    if grant["workspace_id"] != request["workspace_id"] or grant["target"] != request["target"]:
        return "DENY"
    if request["operation"] not in grant["operations"] or not safe_relative_path(request["path"]):
        return "DENY"
    if not is_rfc3339(grant.get("issued_at")) or not is_rfc3339(grant.get("expires_at")):
        return "DENY"
    try:
        now = instant(authority["now"])
        issued_at = instant(grant["issued_at"])
        expires_at = instant(grant["expires_at"])
    except (TypeError, ValueError):
        return "DENY"
    if expires_at <= issued_at or now < issued_at or now >= expires_at:
        return "DENY"
    if request["operation"] in ("update", "delete"):
        if not request.get("expected_revision") or request.get("expected_revision") != authority.get("current_revision"):
            return "DENY"
    elif "expected_revision" in request:
        return "DENY"
    return "ALLOW"


class SQLiteDecisionLedger:
    """Reference durable Engine decision and live-authority store."""

    def __init__(self, database):
        self.connection = sqlite3.connect(database, timeout=10, isolation_level=None)
        self.connection.executescript("""
            CREATE TABLE IF NOT EXISTS live_sessions (
                session_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL,
                status TEXT NOT NULL, expires_at TEXT NOT NULL
            );
            CREATE TABLE IF NOT EXISTS live_grants (
                grant_id TEXT PRIMARY KEY, principal_id TEXT NOT NULL,
                workspace_id TEXT NOT NULL, target_type TEXT NOT NULL,
                target_id TEXT NOT NULL, operations_json TEXT NOT NULL,
                issued_at TEXT NOT NULL, expires_at TEXT NOT NULL,
                revoked INTEGER NOT NULL
            );
            CREATE TABLE IF NOT EXISTS live_memberships (
                principal_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
                status TEXT NOT NULL, PRIMARY KEY (principal_id, workspace_id)
            );
            CREATE TABLE IF NOT EXISTS decisions (
                decision_id TEXT PRIMARY KEY, binding_digest TEXT NOT NULL, binding_json TEXT NOT NULL,
                decision_json TEXT NOT NULL, request_id TEXT NOT NULL UNIQUE,
                grant_id TEXT NOT NULL, session_id TEXT NOT NULL,
                principal_id TEXT NOT NULL, workspace_id TEXT NOT NULL,
                target_type TEXT NOT NULL, target_id TEXT NOT NULL,
                operation TEXT NOT NULL, path_digest TEXT NOT NULL,
                expected_revision TEXT, expires_at TEXT NOT NULL,
                state TEXT NOT NULL CHECK (state IN ('issued','consumed'))
            );
            CREATE TABLE IF NOT EXISTS receipts (
                decision_id TEXT PRIMARY KEY, receipt_json TEXT NOT NULL
            );
        """)

    def issue(self, decision_id, vector, binding_digest):
        authority = vector["authority"]
        grant = vector["grant"]
        request = vector["request"]
        principal_id = authority["principal"]["id"]
        session = authority["session"]
        session_id = session["session_id"]
        decision = make_decision(vector, decision_id)
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            self.connection.execute(
                "INSERT OR IGNORE INTO live_sessions VALUES (?, ?, ?, ?)",
                (session_id, session["principal_id"], session["status"], session["expires_at"]),
            )
            self.connection.execute(
                "INSERT OR IGNORE INTO live_grants VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                (grant["grant_id"], principal_id, grant["workspace_id"], grant["target"]["type"],
                 grant["target"]["id"], json.dumps(grant["operations"], separators=(",", ":")),
                 grant["issued_at"], grant["expires_at"], int(bool(authority.get("grant_revoked")))),
            )
            self.connection.execute(
                "INSERT OR IGNORE INTO live_memberships VALUES (?, ?, ?)",
                (principal_id, request["workspace_id"], authority["membership_status"]),
            )
            live_row = self.connection.execute(
                "SELECT s.status, s.expires_at, g.revoked, g.issued_at, g.expires_at, m.status "
                "FROM live_sessions s JOIN live_grants g ON g.grant_id = ? "
                "JOIN live_memberships m ON m.principal_id = ? AND m.workspace_id = ? "
                "WHERE s.session_id = ?",
                (grant["grant_id"], principal_id, request["workspace_id"], session_id),
            ).fetchone()
            now_value = instant(authority["now"])
            if (
                live_row is None
                or live_row[0] != "active"
                or now_value >= instant(live_row[1])
                or live_row[2] != 0
                or not (instant(live_row[3]) <= now_value < instant(live_row[4]))
                or live_row[5] != "active"
            ):
                self.connection.rollback()
                return False
            self.connection.execute(
                "INSERT INTO decisions VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'issued')",
                (decision_id, binding_digest,
                 json.dumps(decision_binding(vector, decision_id), sort_keys=True, separators=(",", ":")),
                 json.dumps(decision, sort_keys=True, separators=(",", ":")), request["request_id"],
                 grant["grant_id"], session_id, principal_id,
                 request["workspace_id"], request["target"]["type"], request["target"]["id"],
                 request["operation"], "sha256:" + hashlib.sha256(request["path"].encode("utf-8")).hexdigest(),
                 request.get("expected_revision"), min((grant["expires_at"], session["expires_at"]), key=instant)),
            )
            self.connection.commit()
            return True
        except sqlite3.IntegrityError:
            self.connection.rollback()
            return False

    def update_grant(self, grant_id, *, revoked=None, expires_at=None):
        if revoked is not None:
            self.connection.execute("UPDATE live_grants SET revoked = ? WHERE grant_id = ?", (int(revoked), grant_id))
        if expires_at is not None:
            self.connection.execute("UPDATE live_grants SET expires_at = ? WHERE grant_id = ?", (expires_at, grant_id))

    def set_session(self, session_id, *, status=None, expires_at=None):
        if status is not None:
            self.connection.execute("UPDATE live_sessions SET status = ? WHERE session_id = ?", (status, session_id))
        if expires_at is not None:
            self.connection.execute("UPDATE live_sessions SET expires_at = ? WHERE session_id = ?", (expires_at, session_id))

    def update_membership(self, principal_id, workspace_id, status):
        self.connection.execute(
            "UPDATE live_memberships SET status = ? WHERE principal_id = ? AND workspace_id = ?",
            (status, principal_id, workspace_id),
        )

    def consume(self, decision_id, now):
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self.connection.execute(
                "SELECT d.binding_digest, d.binding_json, d.decision_json, d.request_id, d.grant_id, d.session_id, d.state, d.principal_id, d.workspace_id, d.target_type, d.target_id, "
                "d.operation, d.expires_at, s.principal_id, s.status, s.expires_at, "
                "g.principal_id, g.workspace_id, g.target_type, g.target_id, g.operations_json, "
                "g.issued_at, g.expires_at, g.revoked, m.status "
                "FROM decisions d JOIN live_sessions s ON s.session_id = d.session_id "
                "JOIN live_grants g ON g.grant_id = d.grant_id "
                "JOIN live_memberships m ON m.principal_id = d.principal_id AND m.workspace_id = d.workspace_id "
                "WHERE d.decision_id = ?",
                (decision_id,),
            ).fetchone()
            if row is None:
                self.connection.rollback()
                return False
            (stored_binding, binding_json, decision_json, request_id, row_grant_id, row_session_id, state, principal_id, workspace_id, target_type, target_id, operation, decision_expiry,
             session_principal, session_status, session_expiry, grant_principal, grant_workspace, grant_type,
             grant_target, operations_json, grant_issued, grant_expiry, grant_revoked, membership_status) = row
            now_value = instant(now)
            decision = json.loads(decision_json)
            binding = json.loads(binding_json)
            schema = json.loads(SCHEMA_PATH.read_text())
            decision_validator = Draft202012Validator(
                {**schema["$defs"]["decision"], "$defs": schema["$defs"]},
                format_checker=format_checker(),
            )
            encoded_binding = json.dumps(binding, sort_keys=True, separators=(",", ":")).encode("utf-8")
            calculated_binding = "sha256:" + hashlib.sha256(encoded_binding).hexdigest()
            binding_path_digest = "sha256:" + hashlib.sha256(binding.get("path", "").encode("utf-8")).hexdigest()
            valid = (
                decision_validator.is_valid(decision)
                and calculated_binding == stored_binding
                and binding.get("grant_id") == row_grant_id
                and binding.get("session_id") == row_session_id
                and decision.get("schema") == "seif.workspace.file-decision.v1"
                and decision.get("decision_id") == decision_id
                and decision.get("request_id") == request_id
                and binding.get("decision_id") == decision_id
                and binding.get("request_id") == request_id
                and decision.get("outcome") == "ALLOW"
                and decision.get("capability") == "workspace.file.write"
                and decision.get("one_use") is True
                and decision.get("denial_code") is None
                and decision.get("evaluated_at") == binding.get("evaluated_at")
                and decision.get("principal_id") == principal_id
                and binding.get("principal_id") == principal_id
                and decision.get("workspace_id") == workspace_id
                and binding.get("workspace_id") == workspace_id
                and decision.get("target") == {"type": target_type, "id": target_id}
                and binding.get("target") == decision.get("target")
                and decision.get("operation") == operation
                and binding.get("operation") == operation
                and decision.get("path_digest") == self.connection.execute(
                    "SELECT path_digest FROM decisions WHERE decision_id = ?", (decision_id,)
                ).fetchone()[0]
                and decision.get("path_digest") == binding_path_digest
                and decision.get("expected_revision") == binding.get("expected_revision")
                and decision.get("expected_revision") == self.connection.execute(
                    "SELECT expected_revision FROM decisions WHERE decision_id = ?", (decision_id,)
                ).fetchone()[0]
                and instant(decision["evaluated_at"]) <= now_value
                and instant(decision["evaluated_at"]) < instant(decision_expiry)
                and instant(decision_expiry) == min(
                    (instant(binding["grant_expires_at"]), instant(binding["session_expires_at"]))
                )
                and state == "issued"
                and session_principal == principal_id
                and session_status == "active"
                and now_value < instant(session_expiry)
                and now_value < instant(decision_expiry)
                and grant_principal == principal_id
                and grant_workspace == workspace_id
                and grant_type == target_type
                and grant_target == target_id
                and operation in json.loads(operations_json)
                and grant_revoked == 0
                and instant(grant_issued) <= now_value < instant(grant_expiry)
                and membership_status == "active"
            )
            if not valid:
                self.connection.rollback()
                return False
            changed = self.connection.execute(
                "UPDATE decisions SET state = 'consumed' WHERE decision_id = ? AND state = 'issued'",
                (decision_id,),
            ).rowcount
            if changed != 1:
                self.connection.rollback()
                return False
            self.connection.commit()
            return True
        except (sqlite3.IntegrityError, ValueError, TypeError):
            self.connection.rollback()
            return False

    def matches_request(self, decision_id, vector):
        """Model the Editor matching its retained request to Engine's decision."""
        row = self.connection.execute(
            "SELECT decision_json FROM decisions WHERE decision_id = ?", (decision_id,)
        ).fetchone()
        if row is None:
            return False
        decision = json.loads(row[0])
        request = vector["request"]
        expected_path = "sha256:" + hashlib.sha256(request["path"].encode("utf-8")).hexdigest()
        return (
            decision.get("schema") == "seif.workspace.file-decision.v1"
            and decision.get("decision_id") == decision_id
            and decision.get("capability") == "workspace.file.write"
            and decision.get("outcome") == "ALLOW"
            and decision.get("one_use") is True
            and decision.get("denial_code") is None
            and decision.get("request_id") == request.get("request_id")
            and decision.get("principal_id") == vector["authority"]["principal"]["id"]
            and decision.get("workspace_id") == request.get("workspace_id")
            and decision.get("target") == request.get("target")
            and decision.get("operation") == request.get("operation")
            and decision.get("path_digest") == expected_path
            and decision.get("expected_revision") == request.get("expected_revision")
        )

    def submit_receipt(self, receipt):
        """Persist one post-effect receipt only when it matches a consumed decision."""
        receipt_validator = Draft202012Validator(
            json.loads(SCHEMA_PATH.read_text()), format_checker=format_checker()
        )
        if not receipt_validator.is_valid(receipt):
            return False
        self.connection.execute("BEGIN IMMEDIATE")
        try:
            row = self.connection.execute(
                "SELECT decision_json, state FROM decisions WHERE decision_id = ?",
                (receipt.get("decision_id"),),
            ).fetchone()
            if row is None or row[1] != "consumed":
                self.connection.rollback()
                return False
            decision = json.loads(row[0])
            bound_fields = (
                "decision_id", "request_id", "principal_id", "workspace_id",
                "target", "operation", "path_digest", "expected_revision",
            )
            if any(receipt.get(field) != decision.get(field) for field in bound_fields):
                self.connection.rollback()
                return False
            if instant(receipt["completed_at"]) < instant(decision["evaluated_at"]):
                self.connection.rollback()
                return False
            self.connection.execute(
                "INSERT INTO receipts VALUES (?, ?)",
                (receipt["decision_id"], json.dumps(receipt, sort_keys=True, separators=(",", ":"))),
            )
            self.connection.commit()
            return True
        except (sqlite3.IntegrityError, KeyError, TypeError, ValueError):
            self.connection.rollback()
            return False

    def close(self):
        self.connection.close()


def decision_binding(vector, decision_id):
    request = vector["request"]
    binding = {
        "decision_id": decision_id,
        "request_id": request["request_id"],
        "principal_id": vector["authority"]["principal"]["id"],
        "session_id": vector["authority"]["session"]["session_id"],
        "grant_id": vector["grant"]["grant_id"],
        "evaluated_at": vector["authority"]["now"],
        "session_expires_at": vector["authority"]["session"]["expires_at"],
        "grant_expires_at": vector["grant"]["expires_at"],
        "workspace_id": request["workspace_id"],
        "target": request["target"],
        "operation": request["operation"],
        "path": request["path"],
        "expected_revision": request.get("expected_revision"),
    }
    return binding


def decision_binding_digest(vector, decision_id):
    encoded = json.dumps(decision_binding(vector, decision_id), sort_keys=True, separators=(",", ":")).encode("utf-8")
    return "sha256:" + hashlib.sha256(encoded).hexdigest()


def make_decision(vector, decision_id):
    """Build the complete public decision that the durable ledger must retain."""
    request = vector["request"]
    decision = {
        "schema": "seif.workspace.file-decision.v1",
        "decision_id": decision_id,
        "request_id": request["request_id"],
        "capability": "workspace.file.write",
        "outcome": "ALLOW",
        "principal_id": vector["authority"]["principal"]["id"],
        "workspace_id": request["workspace_id"],
        "target": request["target"],
        "operation": request["operation"],
        "path_digest": "sha256:" + hashlib.sha256(request["path"].encode("utf-8")).hexdigest(),
        "evaluated_at": vector["authority"]["now"],
        "one_use": True,
        "denial_code": None,
    }
    if "expected_revision" in request:
        decision["expected_revision"] = request["expected_revision"]
    return decision


def issue_decision(vector, ledger, decision_id):
    """Persist the complete ALLOW binding and its live authority references."""
    if evaluate(vector) != "ALLOW":
        return False
    return ledger.issue(decision_id, vector, decision_binding_digest(vector, decision_id))


def consume_then_apply(vector, effect, ledger, decision_id, *, now=None):
    """Recheck live authority and atomically consume before the Editor effect."""
    if not ledger.matches_request(decision_id, vector):
        return "DENY"
    if not ledger.consume(decision_id, now or vector["authority"]["now"]):
        return "DENY"
    effect()
    return "ALLOW"


def authorize_then_apply(vector, effect, ledger=None, decision_id=None):
    """Persist an ALLOW, recheck live authority, consume, then model one effect."""
    outcome = evaluate(vector)
    if outcome == "ALLOW":
        decision_id = decision_id or "decision-" + vector["id"]
        if ledger is None:
            ledger = SQLiteDecisionLedger(":memory:")
            try:
                if not issue_decision(vector, ledger, decision_id):
                    return "DENY"
                return consume_then_apply(vector, effect, ledger, decision_id)
            finally:
                ledger.close()
        if not issue_decision(vector, ledger, decision_id):
            return "DENY"
        return consume_then_apply(vector, effect, ledger, decision_id)
    return outcome


def test_schema_and_vectors():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text())
    jsonschema.Draft202012Validator.check_schema(schema)
    checker = format_checker()
    validator = jsonschema.Draft202012Validator(schema, format_checker=checker)
    grant_validator = jsonschema.Draft202012Validator({**schema["$defs"]["grant"], "$defs": schema["$defs"]}, format_checker=checker)
    request_validator = jsonschema.Draft202012Validator({**schema["$defs"]["request"], "$defs": schema["$defs"]}, format_checker=checker)
    consume_request_validator = jsonschema.Draft202012Validator({**schema["$defs"]["consume_request"], "$defs": schema["$defs"]})
    consume_response_validator = jsonschema.Draft202012Validator({**schema["$defs"]["consume_response"], "$defs": schema["$defs"]}, format_checker=checker)
    vectors = json.loads(VECTORS_PATH.read_text())
    assert len(vectors) >= 10
    assert len({vector["id"] for vector in vectors}) == len(vectors)
    assert len({vector["request"]["request_id"] for vector in vectors}) == len(vectors)

    for vector in vectors:
        request = vector["request"]
        request_is_valid = request_validator.is_valid(request)
        assert request_is_valid is vector.get("request_schema_valid", True), vector["id"]
        grant = vector["grant"]
        if grant is not None:
            assert not list(grant_validator.iter_errors(grant)), vector["id"]
            malformed_grant = dict(grant)
            malformed_grant["issued_at"] = "not-a-date"
            assert not grant_validator.is_valid(malformed_grant), vector["id"]
        effects = []
        outcome = authorize_then_apply(vector, lambda: effects.append(vector["id"]))
        assert outcome == vector["outcome"], vector["id"]
        assert effects == ([vector["id"]] if vector["outcome"] == "ALLOW" else []), vector["id"]

        decision = {
            "schema": "seif.workspace.file-decision.v1",
            "decision_id": "decision-" + vector["id"],
            "request_id": request["request_id"],
            "capability": "workspace.file.write",
            "outcome": outcome,
            "principal_id": vector["authority"]["principal"]["id"],
            "workspace_id": request["workspace_id"],
            "target": request["target"],
            "operation": request["operation"],
            "path_digest": "sha256:" + hashlib.sha256(request["path"].encode("utf-8")).hexdigest(),
            "evaluated_at": vector["authority"]["now"],
            "one_use": True,
            "denial_code": None if outcome == "ALLOW" else "NOT_AUTHORIZED",
        }
        if "expected_revision" in request:
            decision["expected_revision"] = request["expected_revision"]
        assert validator.is_valid(decision), vector["id"]
        assert "grant_id" not in decision, vector["id"]
        consume_request = {"schema": "seif.workspace.file-decision-consume.v1", "decision_id": decision["decision_id"]}
        assert consume_request_validator.is_valid(consume_request), vector["id"]
        assert not consume_request_validator.is_valid({**consume_request, "workspace_id": request["workspace_id"]}), vector["id"]
        if outcome == "ALLOW":
            consume_response = {
                "schema": "seif.workspace.file-decision-consume-result.v1",
                "decision_id": decision["decision_id"],
                "outcome": "ALLOW",
                "consumed_at": decision["evaluated_at"],
                "denial_code": None,
            }
            assert consume_response_validator.is_valid(consume_response), vector["id"]
            assert not consume_response_validator.is_valid({**consume_response, "grant_id": "grant-1"}), vector["id"]
        else:
            denied_consume_response = {
                "schema": "seif.workspace.file-decision-consume-result.v1",
                "decision_id": decision["decision_id"],
                "outcome": "DENY",
                "consumed_at": decision["evaluated_at"],
                "denial_code": "NOT_AUTHORIZED",
            }
            assert consume_response_validator.is_valid(denied_consume_response), vector["id"]
        invalid_timestamp = dict(decision)
        invalid_timestamp["evaluated_at"] = "not-a-date"
        assert not validator.is_valid(invalid_timestamp), vector["id"]
        no_timezone = dict(decision)
        no_timezone["evaluated_at"] = "2026-12-14T12:30:00"
        assert not validator.is_valid(no_timezone), vector["id"]
        invalid_hour = dict(decision)
        invalid_hour["evaluated_at"] = "2026-12-14T24:00:00Z"
        assert not validator.is_valid(invalid_hour), vector["id"]
        invalid_calendar = dict(decision)
        invalid_calendar["evaluated_at"] = "2026-02-30T12:30:00Z"
        assert not validator.is_valid(invalid_calendar), vector["id"]
        invalid_offset = dict(decision)
        invalid_offset["evaluated_at"] = "2026-12-14T12:30:00+24:00"
        assert not validator.is_valid(invalid_offset), vector["id"]

        if request["operation"] in ("update", "delete"):
            missing_revision = dict(decision)
            missing_revision.pop("expected_revision", None)
            assert not validator.is_valid(missing_revision), vector["id"]

        receipt = None
        if outcome == "ALLOW":
            receipt = {
                "schema": "seif.workspace.file-write-receipt.v1",
                "decision_id": decision["decision_id"],
                "request_id": decision["request_id"],
                "principal_id": decision["principal_id"],
                "workspace_id": decision["workspace_id"],
                "target": decision["target"],
                "operation": decision["operation"],
                "path_digest": decision["path_digest"],
                "result_revision": None if request["operation"] == "delete" else "sha256:" + "c" * 64,
                "completed_at": decision["evaluated_at"],
            }
            if "expected_revision" in request:
                receipt["expected_revision"] = request["expected_revision"]
            assert validator.is_valid(receipt), vector["id"]
            assert receipt == vector["receipt"], vector["id"]
            assert receipt["decision_id"] == decision["decision_id"]
            assert receipt.get("expected_revision") == request.get("expected_revision")
        else:
            assert outcome == "DENY" and not effects and vector["receipt"] is None, vector["id"]


def test_request_schema_requires_revisions_only_for_existing_files():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text())
    validator = jsonschema.Draft202012Validator(
        {**schema["$defs"]["request"], "$defs": schema["$defs"]}, format_checker=format_checker()
    )
    base = {
        "schema": "seif.workspace.file-decision-request.v1",
        "request_id": "request-1",
        "workspace_id": "workspace-1",
        "target": {"type": "project", "id": "project-1"},
        "path": "src/main.py",
    }
    assert validator.is_valid({**base, "operation": "create"})
    assert validator.is_valid({**base, "operation": "update", "expected_revision": "sha256:" + "a" * 64})
    assert not validator.is_valid({**base, "operation": "update"})
    assert not validator.is_valid({**base, "operation": "create", "expected_revision": "sha256:" + "a" * 64})
    for path in ("../outside.txt", "/absolute.txt", "src//main.py", "src/./main.py", "src\\main.py", "dir/"):
        assert not validator.is_valid({**base, "operation": "create", "path": path})


def test_one_use_decision_is_consumed_before_second_effect():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = next(vector for vector in vectors if vector["id"] == "FW-001")
    effects = []
    decision_id = "decision-FW-001"
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "decision-ledger.sqlite"
        ledger_a = SQLiteDecisionLedger(database)
        first = authorize_then_apply(allow, lambda: effects.append("write"), ledger_a, decision_id)
        ledger_a.close()
        ledger_b = SQLiteDecisionLedger(database)
        replay = authorize_then_apply(allow, lambda: effects.append("replay"), ledger_b, decision_id)
        ledger_b.close()

    assert first == "ALLOW"
    assert replay == "DENY"
    assert effects == ["write"]


def test_durable_ledger_retains_complete_issued_decision():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = next(vector for vector in vectors if vector["id"] == "FW-001")
    decision_id = "decision-FW-001-complete-record"
    with tempfile.TemporaryDirectory() as directory:
        ledger = SQLiteDecisionLedger(Path(directory) / "decision-ledger.sqlite")
        assert issue_decision(allow, ledger, decision_id)
        row = ledger.connection.execute(
            "SELECT decision_json, request_id, state FROM decisions WHERE decision_id = ?",
            (decision_id,),
        ).fetchone()
        assert json.loads(row[0]) == make_decision(allow, decision_id)
        assert row[1] == allow["request"]["request_id"]
        assert row[2] == "issued"
        ledger.close()


def test_request_id_cannot_issue_multiple_decisions():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = next(vector for vector in vectors if vector["id"] == "FW-001")
    effects = []
    with tempfile.TemporaryDirectory() as directory:
        ledger = SQLiteDecisionLedger(Path(directory) / "decision-ledger.sqlite")
        assert issue_decision(allow, ledger, "decision-first-for-request")
        assert not issue_decision(allow, ledger, "decision-second-for-request")
        assert consume_then_apply(allow, lambda: effects.append("write"), ledger, "decision-first-for-request") == "ALLOW"
        assert effects == ["write"]
        ledger.close()


def test_revocation_after_atomic_consume_applies_to_next_operation():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = next(vector for vector in vectors if vector["id"] == "FW-001")
    decision_id = "decision-FW-001-revoked-after-consume"
    effects = []
    with tempfile.TemporaryDirectory() as directory:
        ledger = SQLiteDecisionLedger(Path(directory) / "decision-ledger.sqlite")
        assert issue_decision(allow, ledger, decision_id)

        def effect_after_consume():
            ledger.update_grant(allow["grant"]["grant_id"], revoked=True)
            effects.append("authorized in-flight write")

        assert consume_then_apply(allow, effect_after_consume, ledger, decision_id) == "ALLOW"
        assert effects == ["authorized in-flight write"]
        next_allow = json.loads(json.dumps(allow))
        next_allow["request"]["request_id"] = "request-FW-001-next"
        next_decision = decision_id + "-next"
        assert authorize_then_apply(next_allow, lambda: effects.append("unauthorized next write"), ledger, next_decision) == "DENY"
        assert effects == ["authorized in-flight write"]
        ledger.close()


def test_one_use_decision_is_atomically_consumed_across_concurrent_consumers():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = next(vector for vector in vectors if vector["id"] == "FW-001")
    decision_id = "decision-FW-001-race"
    with tempfile.TemporaryDirectory() as directory:
        database = Path(directory) / "decision-ledger.sqlite"
        barrier = threading.Barrier(2)
        results = []
        issuer = SQLiteDecisionLedger(database)
        assert issue_decision(allow, issuer, decision_id)
        issuer.close()

        def consume():
            ledger = SQLiteDecisionLedger(database)
            barrier.wait()
            results.append(ledger.consume(decision_id, allow["authority"]["now"]))
            ledger.close()

        threads = [threading.Thread(target=consume) for _ in range(2)]
        for thread in threads:
            thread.start()
        for thread in threads:
            thread.join(timeout=10)
        assert not any(thread.is_alive() for thread in threads)
        assert sorted(results) == [False, True]
        reopened = SQLiteDecisionLedger(database)
        assert not reopened.consume(decision_id, allow["authority"]["now"])
        reopened.close()


def test_failed_effect_does_not_restore_consumed_decision():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = next(vector for vector in vectors if vector["id"] == "FW-001")
    decision_id = "decision-FW-001-effect-failure"
    with tempfile.TemporaryDirectory() as directory:
        ledger = SQLiteDecisionLedger(Path(directory) / "decision-ledger.sqlite")

        def fail_effect():
            raise OSError("simulated filesystem failure")

        with pytest.raises(OSError, match="simulated filesystem failure"):
            authorize_then_apply(allow, fail_effect, ledger, decision_id)
        effects = []
        assert authorize_then_apply(allow, lambda: effects.append("retry"), ledger, decision_id) == "DENY"
        assert effects == []
        ledger.close()


@pytest.mark.parametrize("changed_state", ["grant-revoked", "session-revoked", "session-expired", "grant-expired", "membership-denied"])
def test_consume_rechecks_live_session_and_grant_before_effect(changed_state):
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = next(vector for vector in vectors if vector["id"] == "FW-001")
    decision_id = "decision-FW-001-recheck-" + changed_state
    effects = []
    with tempfile.TemporaryDirectory() as directory:
        ledger = SQLiteDecisionLedger(Path(directory) / "decision-ledger.sqlite")
        assert issue_decision(allow, ledger, decision_id)
        session_id = allow["authority"]["session"]["session_id"]
        grant_id = allow["grant"]["grant_id"]
        consume_at = allow["authority"]["now"]
        if changed_state == "grant-revoked":
            ledger.update_grant(grant_id, revoked=True)
        elif changed_state == "session-revoked":
            ledger.set_session(session_id, status="revoked")
        elif changed_state == "session-expired":
            ledger.set_session(session_id, expires_at=consume_at)
        elif changed_state == "grant-expired":
            ledger.update_grant(grant_id, expires_at=consume_at)
        else:
            ledger.update_membership(allow["authority"]["principal"]["id"], allow["request"]["workspace_id"], "denied")
        assert consume_then_apply(allow, lambda: effects.append("write"), ledger, decision_id) == "DENY"
        assert effects == []
        ledger.close()


def test_consume_rejects_changed_request_binding():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = next(vector for vector in vectors if vector["id"] == "FW-001")
    decision_id = "decision-FW-001-changed-binding"
    with tempfile.TemporaryDirectory() as directory:
        ledger = SQLiteDecisionLedger(Path(directory) / "decision-ledger.sqlite")
        assert issue_decision(allow, ledger, decision_id)
        changed = json.loads(json.dumps(allow))
        changed["request"]["path"] = "src/other.py"
        effects = []
        assert consume_then_apply(changed, lambda: effects.append("write"), ledger, decision_id) == "DENY"
        assert effects == []
        ledger.close()


def test_rfc3339_lowercase_separators_parse_consistently():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = json.loads(json.dumps(next(vector for vector in vectors if vector["id"] == "FW-001")))
    allow["authority"]["now"] = "2026-12-14t12:30:00z"
    allow["grant"]["issued_at"] = "2026-12-14t12:00:00z"
    allow["grant"]["expires_at"] = "2026-12-14t13:00:00z"
    assert evaluate(allow) == "ALLOW"


def test_membership_denial_fails_closed():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = json.loads(json.dumps(next(vector for vector in vectors if vector["id"] == "FW-001")))
    allow["authority"]["membership_status"] = "denied"
    effects = []
    assert authorize_then_apply(allow, lambda: effects.append("write")) == "DENY"
    assert effects == []


def test_write_receipt_result_revision_matches_operation():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text())
    validator = jsonschema.Draft202012Validator(schema, format_checker=format_checker())
    receipt = {
        "schema": "seif.workspace.file-write-receipt.v1",
        "decision_id": "decision-1",
            "request_id": "request-1",
        "principal_id": "user-1",
        "workspace_id": "workspace-1",
        "target": {"type": "project", "id": "project-1"},
        "operation": "update",
        "path_digest": "sha256:" + "a" * 64,
        "expected_revision": "sha256:" + "b" * 64,
        "result_revision": "sha256:" + "c" * 64,
        "completed_at": "2026-12-14T12:30:00Z",
    }
    assert validator.is_valid(receipt)
    assert not validator.is_valid({**receipt, "result_revision": None})
    assert not validator.is_valid({**receipt, "completed_at": "2026-12-14T24:00:00Z"})
    assert validator.is_valid({**receipt, "operation": "delete", "result_revision": None})
    assert not validator.is_valid({**receipt, "operation": "delete", "result_revision": "sha256:" + "c" * 64})
    create = {key: value for key, value in receipt.items() if key != "expected_revision"}
    create.update(operation="create", result_revision="sha256:" + "c" * 64)
    assert validator.is_valid(create)
    assert not validator.is_valid({**create, "result_revision": None})


def test_filesystem_writer_receipts_bind_post_effect_results_for_all_operations():
    jsonschema = pytest.importorskip("jsonschema")
    schema = json.loads(SCHEMA_PATH.read_text())
    validator = jsonschema.Draft202012Validator(schema, format_checker=format_checker())
    vectors = {vector["id"]: vector for vector in json.loads(VECTORS_PATH.read_text())}

    for vector_id, operation in (("FW-019", "create"), ("FW-001", "update"), ("FW-020", "delete")):
        vector = json.loads(json.dumps(vectors[vector_id]))
        request = vector["request"]
        request["operation"] = operation
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root.joinpath(*request["path"].split("/"))
            if operation in ("update", "delete"):
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(b"pre-effect state")
                revision = "sha256:" + hashlib.sha256(target.read_bytes()).hexdigest()
                request["expected_revision"] = revision
                vector["authority"]["current_revision"] = revision

            ledger = SQLiteDecisionLedger(root / "authority.sqlite")
            decision_id = "decision-" + vector_id + "-effect"
            assert issue_decision(vector, ledger, decision_id)
            unconsumed_receipt = {
                "schema": "seif.workspace.file-write-receipt.v1",
                "request_id": request["request_id"],
                "decision_id": decision_id,
                "principal_id": vector["authority"]["principal"]["id"],
                "workspace_id": request["workspace_id"],
                "target": request["target"],
                "operation": operation,
                "path_digest": "sha256:" + hashlib.sha256(request["path"].encode("utf-8")).hexdigest(),
                "result_revision": ("sha256:" + "d" * 64) if operation != "delete" else None,
                "completed_at": "2026-12-14T12:30:05Z",
            }
            if "expected_revision" in request:
                unconsumed_receipt["expected_revision"] = request["expected_revision"]
            assert not ledger.submit_receipt(unconsumed_receipt), vector_id

            actual = {}
            assert consume_then_apply(
                vector,
                lambda: actual.update(result_revision=apply_file_effect(root, request)),
                ledger,
                decision_id,
            ) == "ALLOW"
            actual_revision = actual["result_revision"]
            completed_at = "2026-12-14T12:30:05Z"
            receipt = {
                "schema": "seif.workspace.file-write-receipt.v1",
                "request_id": request["request_id"],
                "decision_id": decision_id,
                "principal_id": vector["authority"]["principal"]["id"],
                "workspace_id": request["workspace_id"],
                "target": request["target"],
                "operation": operation,
                "path_digest": "sha256:" + hashlib.sha256(request["path"].encode("utf-8")).hexdigest(),
                "result_revision": actual_revision,
                "completed_at": completed_at,
            }
            if "expected_revision" in request:
                receipt["expected_revision"] = request["expected_revision"]
            assert validator.is_valid(receipt), vector_id
            assert instant(receipt["completed_at"]) >= instant(vector["authority"]["now"]), vector_id
            malformed = dict(receipt, result_revision="not-a-revision")
            assert not ledger.submit_receipt(malformed), vector_id
            if operation != "delete":
                trailing_nl = dict(receipt, result_revision=actual_revision + "\n")
                assert not ledger.submit_receipt(trailing_nl), vector_id
            early = dict(receipt, completed_at="2026-12-14T12:29:59Z")
            assert not ledger.submit_receipt(early), vector_id
            fields = ["request_id", "decision_id", "principal_id", "workspace_id", "target", "operation", "path_digest"]
            if "expected_revision" in receipt:
                fields.append("expected_revision")
            for field in fields:
                mismatched = dict(receipt)
                if field == "expected_revision":
                    mismatched[field] = "sha256:" + "f" * 64
                else:
                    mismatched[field] = "unrelated" if isinstance(receipt[field], str) else {"type": "project", "id": "unrelated"}
                assert not ledger.submit_receipt(mismatched), (vector_id, field)
            assert ledger.submit_receipt(receipt), vector_id
            assert not ledger.submit_receipt(receipt), vector_id
            assert (target.exists()) is (operation != "delete"), vector_id
            ledger.close()


@pytest.mark.parametrize("operation", ["create", "update", "delete"])
def test_filesystem_writer_rejects_symlink_target_escape(operation):
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / "workspace"
        outside = Path(directory) / "outside.txt"
        outside_dir = Path(directory) / "outside_dir"
        root.mkdir()
        outside.write_text("protected")
        outside_dir.mkdir()
        (root / "link").symlink_to(outside if operation != "create" else (directory_target := Path(directory) / "missing.txt"))
        (root / "dirlink").symlink_to(outside_dir)
        request = {
            "path": "link",
            "operation": operation,
        }
        if operation in ("update", "delete"):
            request["expected_revision"] = "sha256:" + hashlib.sha256(outside.read_bytes()).hexdigest()
        with pytest.raises(ValueError, match="symlink traversal"):
            apply_file_effect(root, request)
        if operation == "create":
            with pytest.raises(ValueError, match="symlink traversal"):
                apply_file_effect(root, {"path": "dirlink/escaped.txt", "operation": "create"})
            assert not directory_target.exists()
            assert not (outside_dir / "escaped.txt").exists()
        else:
            existing = outside_dir / "existing.txt"
            existing.write_text("dir-protected")
            dir_req = {
                "path": "dirlink/existing.txt",
                "operation": operation,
                "expected_revision": "sha256:" + hashlib.sha256(existing.read_bytes()).hexdigest(),
            }
            with pytest.raises(ValueError, match="symlink traversal"):
                apply_file_effect(root, dir_req)
            assert existing.read_text() == "dir-protected"
        assert outside.read_text() == "protected"


def test_evaluate_enforces_expected_revision_per_operation():
    vectors = json.loads(VECTORS_PATH.read_text())
    by_id = {vector["id"]: vector for vector in vectors}
    update_missing = json.loads(json.dumps(by_id["FW-001"]))
    update_missing["request"].pop("expected_revision")
    update_missing["authority"]["current_revision"] = None
    assert evaluate(update_missing) == "DENY"

    create_with_rev = json.loads(json.dumps(by_id["FW-019"]))
    create_with_rev["request"]["expected_revision"] = "sha256:" + "a" * 64
    assert evaluate(create_with_rev) == "DENY"


def test_request_path_rejects_newline_and_control_char_bypasses():
    schema = json.loads(SCHEMA_PATH.read_text())
    request_validator = Draft202012Validator({**schema["$defs"]["request"], "$defs": schema["$defs"]}, format_checker=format_checker())
    vectors = json.loads(VECTORS_PATH.read_text())
    base = next(vector["request"] for vector in vectors if vector["id"] == "FW-019")
    for bad_path in ("a\n", "src/main.py\n", "a/b\n", "a\n/../b", "a\n/./b", "a\n/", "a\n//b", "a\n\\b", "a\r/../b", "a\x00b"):
        assert not safe_relative_path(bad_path), repr(bad_path)
        assert not request_validator.is_valid({**base, "path": bad_path}), repr(bad_path)
    digest_validator = Draft202012Validator({**schema["$defs"]["digest"], "$defs": schema["$defs"]})
    assert not digest_validator.is_valid("sha256:" + "a" * 64 + "\n")
    id_validator = Draft202012Validator({**schema["$defs"]["id"], "$defs": schema["$defs"]})
    for bad_id in ("user-1\n", "user-1\r", "user\x001", "user\t1", "user\x7f1", "user\u20281"):
        assert not id_validator.is_valid(bad_id), repr(bad_id)
    assert id_validator.is_valid("user-1")
    grant_validator = Draft202012Validator({**schema["$defs"]["grant"], "$defs": schema["$defs"]})
    base_grant = next(vector["grant"] for vector in vectors if vector["id"] == "FW-001")
    for bad_pointer in ("not-a-pointer", "/file_writers/0\n", "/file_writers/\x00", "/~2"):
        bad_grant = json.loads(json.dumps(base_grant))
        bad_grant["source"]["pointer"] = bad_pointer
        assert not grant_validator.is_valid(bad_grant), repr(bad_pointer)
    dt_validator = Draft202012Validator({**schema["$defs"]["date_time"], "$defs": schema["$defs"]})
    for bad_dt in ("not-a-date", "2026-12-14T12:30:00Z\n", "2026-12-14T12:30:60Z", "2026-12-14T24:00:00Z", "2026-12-14T12:30:00"):
        assert not dt_validator.is_valid(bad_dt), repr(bad_dt)
    assert dt_validator.is_valid("2026-12-14T12:30:00Z")
    assert not safe_relative_path("a" * 513)


def test_evaluate_fails_closed_on_malformed_timestamps():
    vectors = json.loads(VECTORS_PATH.read_text())
    base = next(vector for vector in vectors if vector["id"] == "FW-001")
    for bad_ts in ("not-a-date", "2026-12-14T13:00:00", "2026-12-14T12:30:60Z"):
        mutated = json.loads(json.dumps(base))
        mutated["grant"]["expires_at"] = bad_ts
        assert evaluate(mutated) == "DENY", bad_ts
        mutated_issued = json.loads(json.dumps(base))
        mutated_issued["grant"]["issued_at"] = bad_ts
        assert evaluate(mutated_issued) == "DENY", bad_ts


def test_consume_rejects_tampered_decision_or_binding_fields():
    vectors = json.loads(VECTORS_PATH.read_text())
    allow = next(vector for vector in vectors if vector["id"] == "FW-001")
    for field, bad_value in (
        ("capability", "workspace.file.admin"),
        ("one_use", False),
        ("expected_revision", "sha256:" + "f" * 64),
        ("evaluated_at", "2026-12-14T12:31:00Z"),
        ("outcome", "DENY"),
    ):
        with tempfile.TemporaryDirectory() as directory:
            ledger = SQLiteDecisionLedger(Path(directory) / "decision-ledger.sqlite")
            decision_id = "decision-tamper-" + field
            assert issue_decision(allow, ledger, decision_id)
            row = ledger.connection.execute(
                "SELECT decision_json FROM decisions WHERE decision_id = ?", (decision_id,)
            ).fetchone()
            tampered = json.loads(row[0])
            tampered[field] = bad_value
            if field == "outcome":
                tampered["denial_code"] = "NOT_AUTHORIZED"
            ledger.connection.execute(
                "UPDATE decisions SET decision_json = ? WHERE decision_id = ?",
                (json.dumps(tampered, sort_keys=True, separators=(",", ":")), decision_id),
            )
            if field == "outcome":
                assert not ledger.matches_request(decision_id, allow)
            assert not ledger.consume(decision_id, allow["authority"]["now"]), field
            ledger.close()

    with tempfile.TemporaryDirectory() as directory:
        ledger = SQLiteDecisionLedger(Path(directory) / "decision-ledger.sqlite")
        decision_id = "decision-tamper-binding-digest"
        assert issue_decision(allow, ledger, decision_id)
        ledger.connection.execute(
            "UPDATE decisions SET binding_digest = ? WHERE decision_id = ?",
            ("sha256:" + "0" * 64, decision_id),
        )
        assert not ledger.consume(decision_id, allow["authority"]["now"])
        ledger.close()


def test_session_state_is_independent_from_grant_revocation():
    vectors = json.loads(VECTORS_PATH.read_text())
    by_id = {vector["id"]: vector for vector in vectors}
    assert evaluate(by_id["FW-021"]) == "DENY"
    assert evaluate(by_id["FW-022"]) == "DENY"
    assert evaluate(by_id["FW-023"]) == "DENY"
    allow = json.loads(json.dumps(by_id["FW-001"]))
    allow["authority"]["session"]["principal_id"] = "another-user"
    assert evaluate(allow) == "DENY"
