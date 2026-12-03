from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

from auditor.schemas import AuditVerdict

GENESIS_HASH = "0" * 64


class IdempotencyConflictError(ValueError):
    """Raised when the same (call_id, policy_version) is submitted with a different input_hash or policy_hash."""


def canonical_verdict_bytes(verdict: AuditVerdict) -> bytes:
    """Canonical JSON bytes excluding wall-clock audited_at_utc for byte-identical determinism."""
    data = verdict.model_dump(mode="json", exclude={"audited_at_utc"})
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verdict_digest(verdict: AuditVerdict) -> str:
    return hashlib.sha256(canonical_verdict_bytes(verdict)).hexdigest()


class AuditLedger:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.anchor_path = Path(f"{self.db_path}.head.sha256")
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=30.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_verdicts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_id TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    policy_hash TEXT NOT NULL DEFAULT '',
                    status TEXT NOT NULL,
                    input_hash TEXT NOT NULL DEFAULT '',
                    payload_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    record_hash TEXT NOT NULL,
                    UNIQUE(call_id, policy_version)
                )
                """
            )
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS audit_conflicts (
                    conflict_id INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_id TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    new_input_hash TEXT NOT NULL,
                    new_policy_hash TEXT NOT NULL,
                    reason TEXT NOT NULL,
                    recorded_at_utc TEXT NOT NULL
                )
                """
            )

    @staticmethod
    def _hash_row(prev_hash: str, status: str, payload_json: str) -> str:
        h = hashlib.sha256()
        h.update(prev_hash.encode("utf-8"))
        h.update(b"|")
        h.update(status.encode("utf-8"))
        h.update(b"|")
        h.update(payload_json.encode("utf-8"))
        return h.hexdigest()

    def _write_anchor(self, head_hash: str) -> None:
        self.anchor_path.write_text(head_hash, encoding="utf-8")

    def read_anchor(self) -> str | None:
        if not self.anchor_path.exists():
            return None
        return self.anchor_path.read_text(encoding="utf-8").strip()

    def head_hash(self) -> str:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT record_hash FROM audit_verdicts ORDER BY seq DESC LIMIT 1"
            ).fetchone()
        return str(row[0]) if row else GENESIS_HASH

    def append(self, verdict: AuditVerdict) -> tuple[str, bool]:
        """
        Append verdict idempotently.
        Returns (record_hash, created).
        Raises IdempotencyConflictError if (call_id, policy_version) exists with a different input_hash or policy_hash.
        """
        payload_json = canonical_verdict_bytes(verdict).decode("utf-8")
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                existing = conn.execute(
                    "SELECT input_hash, policy_hash, record_hash FROM audit_verdicts WHERE call_id = ? AND policy_version = ?",
                    (verdict.call_id, verdict.policy_version),
                ).fetchone()
                if existing is not None:
                    existing_hash, existing_policy_hash, existing_record_hash = existing
                    if verdict.input_hash and existing_hash and existing_hash != verdict.input_hash:
                        conn.execute("ROLLBACK;")
                        raise IdempotencyConflictError(
                            f"Input hash conflict for ({verdict.call_id}, {verdict.policy_version}): "
                            f"existing={existing_hash[:12]} != new={verdict.input_hash[:12]}"
                        )
                    if verdict.policy_hash and existing_policy_hash and existing_policy_hash != verdict.policy_hash:
                        conn.execute("ROLLBACK;")
                        raise IdempotencyConflictError(
                            f"Policy hash conflict for ({verdict.call_id}, {verdict.policy_version}): "
                            f"policy edited without version bump"
                        )
                    conn.execute("COMMIT;")
                    return str(existing_record_hash), False

                last = conn.execute(
                    "SELECT record_hash FROM audit_verdicts ORDER BY seq DESC LIMIT 1"
                ).fetchone()
                prev_hash = last[0] if last else GENESIS_HASH
                record_hash = self._hash_row(prev_hash, verdict.status.value, payload_json)

                conn.execute(
                    """
                    INSERT INTO audit_verdicts
                    (call_id, policy_version, policy_hash, status, input_hash, payload_json, prev_hash, record_hash)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        verdict.call_id,
                        verdict.policy_version,
                        verdict.policy_hash,
                        verdict.status.value,
                        verdict.input_hash,
                        payload_json,
                        prev_hash,
                        record_hash,
                    ),
                )
                conn.execute("COMMIT;")
                self._write_anchor(record_hash)
                return record_hash, True
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    def record_conflict(self, verdict: AuditVerdict, reason: str) -> None:
        """Persist idempotency and policy conflict attempts to the audit_conflicts table."""
        with self._connect() as conn:
            conn.execute("BEGIN IMMEDIATE;")
            try:
                conn.execute(
                    """
                    INSERT INTO audit_conflicts
                    (call_id, policy_version, new_input_hash, new_policy_hash, reason, recorded_at_utc)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        verdict.call_id,
                        verdict.policy_version,
                        verdict.input_hash,
                        verdict.policy_hash,
                        reason,
                        verdict.audited_at_utc.isoformat(),
                    ),
                )
                conn.execute("COMMIT;")
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK;")
                raise

    def conflict_count(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM audit_conflicts").fetchone()[0])

    def verify_chain(
        self, expected_head: str | None = None, check_anchor: bool = True
    ) -> tuple[bool, str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, status, payload_json, prev_hash, record_hash FROM audit_verdicts ORDER BY seq ASC"
            ).fetchall()

        expected_prev = GENESIS_HASH
        for seq, status, payload_json, prev_hash, record_hash in rows:
            if prev_hash != expected_prev:
                return False, f"Chain mismatch at seq={seq}"
            if self._hash_row(prev_hash, status, payload_json) != record_hash:
                return False, f"Tampered row detected at seq={seq}"
            expected_prev = record_hash

        if expected_head is not None and expected_head != expected_prev:
            return False, "Head hash mismatch (possible truncation)"

        if check_anchor:
            anchored = self.read_anchor()
            if anchored is not None and anchored != expected_prev:
                return False, "Anchor hash mismatch (possible truncation)"

        return True, expected_prev

    def count(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM audit_verdicts").fetchone()[0])

    def get_by_call_id(self, call_id: str) -> dict | None:
        with self._connect() as conn:
            row = conn.execute(
                """
                SELECT seq, call_id, policy_version, policy_hash, status, input_hash, payload_json, prev_hash, record_hash
                FROM audit_verdicts
                WHERE call_id = ?
                ORDER BY seq DESC
                LIMIT 1
                """,
                (call_id,),
            ).fetchone()
        if row is None:
            return None
        return {
            "seq": row[0],
            "call_id": row[1],
            "policy_version": row[2],
            "policy_hash": row[3],
            "status": row[4],
            "input_hash": row[5],
            "payload": json.loads(row[6]),
            "prev_hash": row[7],
            "record_hash": row[8],
        }