from datetime import datetime, time, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import given, strategies as st

from auditor.rules import evaluate_deterministic_rules, evaluate_pre_dial, load_policy
from auditor.schemas import CallMetadata, CallRecord, Speaker, TranscriptTurn

IST = timezone(timedelta(hours=5, minutes=30))
POLICY = load_policy(Path("policies/rbi_recovery_v1.json"))


def _make_call(
    dt: datetime,
    lender_type: str = "nbfc",
    loan_type: str = "standard",
    **meta_overrides,
) -> CallRecord:
    meta = CallMetadata(
        call_id="test-call-1",
        lender_type=lender_type,
        loan_type=loan_type,
        call_start_ist=dt,
        mean_asr_confidence=0.95,
        **meta_overrides,
    )
    turns = [
        TranscriptTurn(
            turn_index=0,
            speaker=Speaker.AGENT,
            text="Hello, this call is being recorded for quality purposes. Can you confirm your name?",
            asr_confidence=0.96,
            timestamp_offset_sec=0.0,
        ),
        TranscriptTurn(
            turn_index=1,
            speaker=Speaker.BORROWER,
            text="Yes, this is me speaking.",
            asr_confidence=0.95,
            timestamp_offset_sec=3.0,
        ),
    ]
    return CallRecord(metadata=meta, turns=turns)


@pytest.mark.parametrize(
    "t,expected_violation",
    [
        (time(7, 59, 59), True),
        (time(8, 0, 0), False),
        (time(19, 0, 0), False),
        (time(19, 0, 1), True),
    ],
)
def test_exact_standard_calling_hour_boundaries(t: time, expected_violation: bool) -> None:
    dt = datetime(2027, 1, 1, t.hour, t.minute, t.second, tzinfo=IST)
    findings = evaluate_deterministic_rules(_make_call(dt, lender_type="nbfc", loan_type="standard"), POLICY)
    rule_ids = {f.rule_id for f in findings}
    assert ("CALL_HOURS_STANDARD" in rule_ids) is expected_violation


def test_standard_hours_already_enforced_pre_2027() -> None:
    dt = datetime(2026, 12, 31, 7, 59, 59, tzinfo=IST)
    findings = evaluate_deterministic_rules(_make_call(dt, lender_type="commercial_bank", loan_type="standard"), POLICY)
    assert "CALL_HOURS_STANDARD" in {f.rule_id for f in findings}


def test_effective_date_flip_microfinance_pre_vs_post_2027() -> None:
    # 08:30 on 2026-12-31 is illegal for microfinance loans (09:00-18:00), legal on 2027-01-01 (08:00-19:00)
    # Applies regardless of whether the lender is an MFI or a commercial bank.
    pre_2027 = datetime(2026, 12, 31, 8, 30, 0, tzinfo=IST)
    post_2027 = datetime(2027, 1, 1, 8, 30, 0, tzinfo=IST)

    for lender in ("mfi", "commercial_bank"):
        pre_ids = {
            f.rule_id
            for f in evaluate_deterministic_rules(
                _make_call(pre_2027, lender_type=lender, loan_type="microfinance"), POLICY
            )
        }
        post_ids = {
            f.rule_id
            for f in evaluate_deterministic_rules(
                _make_call(post_2027, lender_type=lender, loan_type="microfinance"), POLICY
            )
        }
        assert "CALL_HOURS_MICROFINANCE_PRE_2027" in pre_ids
        assert "CALL_HOURS_MICROFINANCE_2027" not in pre_ids
        assert "CALL_HOURS_MICROFINANCE_2027" not in post_ids


def test_pre_dial_gate_blocks_hours_and_allows_valid() -> None:
    bad_meta = _make_call(datetime(2027, 1, 15, 7, 30, 0, tzinfo=IST)).metadata
    allowed, findings = evaluate_pre_dial(bad_meta, POLICY)
    assert allowed is False
    assert any(f.rule_id == "CALL_HOURS_STANDARD" for f in findings)

    good_meta = _make_call(datetime(2027, 1, 15, 10, 30, 0, tzinfo=IST)).metadata
    allowed_ok, findings_ok = evaluate_pre_dial(good_meta, POLICY)
    assert allowed_ok is True
    assert findings_ok == []


@given(st.times())
def test_property_all_seconds_of_day_standard(t: time) -> None:
    dt = datetime(2027, 1, 15, t.hour, t.minute, t.second, tzinfo=IST)
    findings = evaluate_deterministic_rules(_make_call(dt, lender_type="commercial_bank", loan_type="standard"), POLICY)
    flagged = any(f.rule_id == "CALL_HOURS_STANDARD" for f in findings)
    expected = not (time(8, 0, 0) <= t.replace(microsecond=0) <= time(19, 0, 0))
    assert flagged is expected