import copy
import json
from pathlib import Path

import pytest

from auditor.cli import cmd_audit_file, cmd_pre_dial
from auditor.ledger import AuditLedger, IdempotencyConflictError
from auditor.router import audit_call
from auditor.rules import load_policy

POLICY_PATH = Path("policies/rbi_recovery_v1.json")


def _sample_call(call_id: str = "edge-1", text: str = "Hello, this call is recorded. Confirm your name?") -> dict:
    return {
        "metadata": {
            "call_id": call_id,
            "lender_type": "nbfc",
            "loan_type": "standard",
            "call_start_ist": "2027-01-15T11:00:00+05:30",
            "prior_calls_last_24h": 0,
            "suppression_active": False,
            "borrower_avoid_windows": [],
            "mean_asr_confidence": 0.95,
        },
        "turns": [
            {"turn_index": 0, "speaker": "agent", "text": text, "asr_confidence": 0.95, "timestamp_offset_sec": 0.0},
            {"turn_index": 1, "speaker": "borrower", "text": "Yes, this is me.", "asr_confidence": 0.95, "timestamp_offset_sec": 2.0},
        ],
    }


def test_post_call_omitted_vs_empty_safety_metadata() -> None:
    policy = load_policy(POLICY_PATH)

    # Explicit empty borrower_avoid_windows=[] -> PASS
    explicit = _sample_call("explicit-1")
    explicit["metadata"]["borrower_avoid_windows"] = []
    assert audit_call(explicit, policy).status.value == "pass"

    # Omitted borrower_avoid_windows -> FAIL CLOSED (NEEDS_REVIEW)
    omitted = _sample_call("omitted-1")
    omitted["metadata"].pop("borrower_avoid_windows", None)
    v = audit_call(omitted, policy)
    assert v.status.value == "needs_review"
    assert "missing_safety_metadata" in v.review_reasons


def test_pre_dial_blocks_when_safety_fields_omitted(tmp_path: Path, capsys) -> None:
    jsonl = tmp_path / "missing_fields.jsonl"
    call = _sample_call("missing-1")
    del call["metadata"]["prior_calls_last_24h"]
    del call["metadata"]["suppression_active"]
    jsonl.write_text(json.dumps(call) + "\n", encoding="utf-8")

    assert cmd_pre_dial(jsonl, POLICY_PATH) == 0
    out = capsys.readouterr().out
    assert "BLOCK" in out and "FAIL_CLOSED_MISSING_FIELDS" in out
    assert "allowed=0 blocked=1" in out


def test_edited_policy_same_version_raises_conflict(tmp_path: Path) -> None:
    policy_v1 = load_policy(POLICY_PATH)
    policy_edited = copy.deepcopy(policy_v1)
    # Edit a rule without bumping policy_version
    policy_edited["rules"][0]["params"]["end_time"] = "18:00:00"

    ledger = AuditLedger(tmp_path / "ledger.db")
    call = _sample_call("pol-edit-1")
    ledger.append(audit_call(call, policy_v1))

    with pytest.raises(IdempotencyConflictError):
        ledger.append(audit_call(call, policy_edited))


def test_batch_audit_records_conflict_and_continues(tmp_path: Path) -> None:
    jsonl = tmp_path / "batch_conflict.jsonl"
    c1 = _sample_call("dup-id", "Hello, this call is recorded. Confirm your name?")
    c2 = _sample_call("dup-id", "Hello, this call is recorded. DIFFERENT TRANSCRIPT.")
    c3 = _sample_call("after-conflict", "Hello, this call is recorded. Confirm your name?")
    jsonl.write_text("\n".join(json.dumps(c) for c in (c1, c2, c3)) + "\n", encoding="utf-8")

    assert cmd_audit_file(jsonl, POLICY_PATH, tmp_path / "out") == 0
    lines = (tmp_path / "out" / "audit_verdicts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(lines) == 3
    verdicts = [json.loads(line) for line in lines]
    assert verdicts[0]["status"] == "pass"
    assert verdicts[1]["status"] == "needs_review"
    assert "idempotency_conflict" in verdicts[1]["review_reasons"]
    assert verdicts[2]["status"] == "pass"

    ledger = AuditLedger(tmp_path / "out" / "file_audit_ledger.db")
    assert ledger.conflict_count() == 1