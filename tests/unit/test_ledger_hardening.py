import sqlite3
from pathlib import Path
from datetime import datetime, timezone
import pytest

from auditor.ledger import AuditLedger, IdempotencyConflictError
from auditor.schemas import AuditVerdict, VerdictStatus

def _verdict(call_id: str, input_hash: str) -> AuditVerdict:
    return AuditVerdict(
        call_id=call_id,
        policy_version="rbi-recovery-2027.2",
        status=VerdictStatus.PASS,
        input_hash=input_hash,
        audited_at_utc=datetime.now(timezone.utc),
    )


def test_idempotency_conflict_raises_on_mutated_transcript(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "ledger.db")
    assert ledger.append(_verdict("call-1", "hash-aaa")) is True
    # Exact replay -> idempotent no-op
    assert ledger.append(_verdict("call-1", "hash-aaa")) is False
    # Mutated payload with same call_id -> conflict error
    with pytest.raises(IdempotencyConflictError):
        ledger.append(_verdict("call-1", "hash-bbb"))
def test_idempotency_conflict_raises_on_mutated_transcript(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "ledger.db")
    _, created_1 = ledger.append(_verdict("call-1", "hash-aaa"))
    assert created_1 is True
    # Exact replay -> idempotent no-op
    _, created_2 = ledger.append(_verdict("call-1", "hash-aaa"))
    assert created_2 is False
    # Mutated payload with same call_id -> conflict error
    with pytest.raises(IdempotencyConflictError):
        ledger.append(_verdict("call-1", "hash-bbb"))

def test_tail_truncation_detected_via_external_anchor(tmp_path: Path) -> None:
    db_path = tmp_path / "ledger.db"
    ledger = AuditLedger(db_path)
    ledger.append(_verdict("call-1", "hash-1"))
    ledger.append(_verdict("call-2", "hash-2"))
    ok, _ = ledger.verify_chain(check_anchor=True)
    assert ok is True

    # Attacker deletes the last row directly from SQLite
    conn = sqlite3.connect(db_path)
    conn.execute("DELETE FROM audit_verdicts WHERE call_id = 'call-2'")
    conn.commit()
    conn.close()

    # Internal chain still looks valid without anchor, but anchor catches truncation
    ok_no_anchor, _ = ledger.verify_chain(check_anchor=False)
    ok_with_anchor, _ = ledger.verify_chain(check_anchor=True)
    assert ok_no_anchor is True
    assert ok_with_anchor is False