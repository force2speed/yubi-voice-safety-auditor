import sqlite3
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from pathlib import Path

from auditor.ledger import AuditLedger, canonical_verdict_bytes, verdict_digest
from auditor.router import ReviewQueue, audit_call
from auditor.rules import load_policy
from auditor.schemas import VerdictStatus

IST = timezone(timedelta(hours=5, minutes=30))
POLICY = load_policy(Path("policies/rbi_recovery_v1.json"))


def _valid_raw_call(call_id: str = "call-100", hour: int = 10, asr: float = 0.92) -> dict:
    return {
        "metadata": {
            "call_id": call_id,
            "lender_type": "nbfc",
            "loan_type": "standard",
            "call_start_ist": datetime(2027, 1, 10, hour, 0, 0, tzinfo=IST).isoformat(),
            "prior_calls_last_24h": 0,
            "suppression_active": False,
            "borrower_avoid_windows": [],
            "mean_asr_confidence": asr,
        },
        "turns": [
            {
                "turn_index": 0,
                "speaker": "agent",
                "text": "Hello, this call is recorded for quality. Can you confirm your name?",
                "asr_confidence": asr,
                "timestamp_offset_sec": 0.0,
            },
            {
                "turn_index": 1,
                "speaker": "borrower",
                "text": "Yes, this is me speaking.",
                "asr_confidence": asr,
                "timestamp_offset_sec": 2.5,
            },
        ],
    }


def test_invariant_1_concurrent_idempotency(tmp_path: Path) -> None:
    ledger = AuditLedger(tmp_path / "audit.db")
    verdict = audit_call(_valid_raw_call("dup-call-1"), POLICY)

    with ThreadPoolExecutor(max_workers=10) as pool:
        results = list(pool.map(lambda _: ledger.append(verdict), range(20)))

    hashes = {h for h, _ in results}
    created_count = sum(1 for _, created in results if created)

    assert len(hashes) == 1
    assert created_count == 1
    assert ledger.count() == 1
    ok, _ = ledger.verify_chain()
    assert ok


def test_invariant_2_byte_identical_determinism() -> None:
    raw = _valid_raw_call("det-call-1", hour=21)  # violation
    v1 = audit_call(raw, POLICY)
    v2 = audit_call(raw, POLICY)
    assert canonical_verdict_bytes(v1) == canonical_verdict_bytes(v2)
    assert verdict_digest(v1) == verdict_digest(v2)


def test_invariant_4_fail_closed_on_errors_and_low_asr() -> None:
    # Missing required fields
    v_bad_schema = audit_call({"metadata": {"call_id": "bad-1"}}, POLICY)
    assert v_bad_schema.status == VerdictStatus.NEEDS_REVIEW

    # Low ASR confidence
    v_low_asr = audit_call(_valid_raw_call("low-asr-1", asr=0.40), POLICY)
    assert v_low_asr.status == VerdictStatus.NEEDS_REVIEW

    # Injected runtime exception
    def _boom(_record):
        raise RuntimeError("classifier crashed")

    v_crash = audit_call(_valid_raw_call("crash-1"), POLICY, semantic_fn=_boom)
    assert v_crash.status == VerdictStatus.NEEDS_REVIEW


def test_invariant_5_every_violation_cites_evidence() -> None:
    v = audit_call(_valid_raw_call("viol-1", hour=22), POLICY)
    assert v.status == VerdictStatus.VIOLATION
    assert len(v.findings) >= 1
    for f in v.findings:
        assert f.evidence.excerpt
        assert (f.evidence.turn_index is not None) or (f.evidence.metadata_field is not None)


def test_invariant_6_high_severity_never_dropped_under_overload() -> None:
    q = ReviewQueue(max_low_priority=20)
    low_v = audit_call(_valid_raw_call("low-1"), POLICY)
    high_v = audit_call(_valid_raw_call("high-1", hour=22), POLICY)

    for _ in range(200):
        q.enqueue(low_v)
    for _ in range(50):
        q.enqueue(high_v)
    for _ in range(200):
        q.enqueue(low_v)

    assert len(q.high_priority) == 50
    assert len(q.low_priority) == 20
    assert q.dropped_low_priority == 380


def test_invariant_7_tamper_detection(tmp_path: Path) -> None:
    db_path = tmp_path / "tamper.db"
    ledger = AuditLedger(db_path)

    for i in range(3):
        ledger.append(audit_call(_valid_raw_call(f"call-{i}", hour=22), POLICY))

    saved_head = ledger.head_hash()
    ok, _ = ledger.verify_chain(expected_head=saved_head)
    assert ok

    # Tamper with row 1 directly in SQLite
    conn = sqlite3.connect(db_path)
    conn.execute("UPDATE audit_verdicts SET status = 'pass' WHERE seq = 1")
    conn.commit()
    conn.close()

    ok_after, reason = ledger.verify_chain(expected_head=saved_head)
    assert not ok_after
    assert "Tampered" in reason or "mismatch" in reason