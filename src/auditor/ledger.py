from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path
from typing import Optional

from auditor.schemas import AuditVerdict

GENESIS_HASH = "0" * 64


def canonical_verdict_bytes(verdict: AuditVerdict) -> bytes:
    """Deterministic serialization excluding wall-clock audited_at_utc."""
    data = verdict.model_dump(mode="json", exclude={"audited_at_utc"})
    return json.dumps(data, sort_keys=True, separators=(",", ":")).encode("utf-8")


def verdict_digest(verdict: AuditVerdict) -> str:
    return hashlib.sha256(canonical_verdict_bytes(verdict)).hexdigest()


class AuditLedger:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = str(db_path)
        self._init_db()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path, timeout=10.0, isolation_level=None)
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA busy_timeout=5000;")
        conn.execute("PRAGMA synchronous=FULL;")
        return conn

    def _init_db(self) -> None:
        with self._connect() as conn:
            conn.execute(
                """
                CREATE TABLE IF NOT EXISTS verdicts (
                    seq INTEGER PRIMARY KEY AUTOINCREMENT,
                    call_id TEXT NOT NULL,
                    policy_version TEXT NOT NULL,
                    status TEXT NOT NULL,
                    verdict_json TEXT NOT NULL,
                    prev_hash TEXT NOT NULL,
                    row_hash TEXT NOT NULL,
                    UNIQUE(call_id, policy_version)
                )
                """
            )

    def append(self, verdict: AuditVerdict) -> tuple[str, bool]:
        """Idempotently append verdict. Returns (row_hash, created)."""
        payload_bytes = canonical_verdict_bytes(verdict)
        payload_str = payload_bytes.decode("utf-8")

        conn = self._connect()
        try:
            conn.execute("BEGIN IMMEDIATE")
            existing = conn.execute(
                "SELECT row_hash FROM verdicts WHERE call_id = ? AND policy_version = ?",
                (verdict.call_id, verdict.policy_version),
            ).fetchone()
            if existing is not None:
                conn.execute("COMMIT")
                return existing[0], False

            head = conn.execute(
                "SELECT row_hash FROM verdicts ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            prev_hash = head[0] if head is not None else GENESIS_HASH

            chain_input = f"{prev_hash}|{verdict.call_id}|{verdict.policy_version}|{verdict.status.value}|{payload_str}"
            row_hash = hashlib.sha256(chain_input.encode("utf-8")).hexdigest()

            conn.execute(
                """
                INSERT INTO verdicts (call_id, policy_version, status, verdict_json, prev_hash, row_hash)
                VALUES (?, ?, ?, ?, ?, ?)
                """,
                (
                    verdict.call_id,
                    verdict.policy_version,
                    verdict.status.value,
                    payload_str,
                    prev_hash,
                    row_hash,
                ),
            )
            conn.execute("COMMIT")
            return row_hash, True
        except Exception:
            conn.execute("ROLLBACK")
            raise
        finally:
            conn.close()

    def head_hash(self) -> str:
        with self._connect() as conn:
            row = conn.execute(
                "SELECT row_hash FROM verdicts ORDER BY seq DESC LIMIT 1"
            ).fetchone()
            return row[0] if row is not None else GENESIS_HASH

    def count(self) -> int:
        with self._connect() as conn:
            return int(conn.execute("SELECT COUNT(*) FROM verdicts").fetchone()[0])

    def verify_chain(self, expected_head: Optional[str] = None) -> tuple[bool, str]:
        with self._connect() as conn:
            rows = conn.execute(
                "SELECT seq, call_id, policy_version, status, verdict_json, prev_hash, row_hash "
                "FROM verdicts ORDER BY seq ASC"
            ).fetchall()

        prev_hash = GENESIS_HASH
        for seq, call_id, policy_version, status, verdict_json, stored_prev, stored_hash in rows:
            if stored_prev != prev_hash:
                return False, f"Broken prev_hash at seq={seq}"
            chain_input = f"{prev_hash}|{call_id}|{policy_version}|{status}|{verdict_json}"
            recomputed = hashlib.sha256(chain_input.encode("utf-8")).hexdigest()
            if recomputed != stored_hash:
                return False, f"Tampered row_hash at seq={seq}"
            prev_hash = stored_hash

        if expected_head is not None and prev_hash != expected_head:
            return False, f"Head hash mismatch: expected {expected_head}, got {prev_hash}"
        return True, prev_hash