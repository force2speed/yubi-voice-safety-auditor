from datetime import datetime, time, timedelta, timezone
from pathlib import Path

import pytest
from hypothesis import given, strategies as st

from auditor.rules import evaluate_deterministic_rules, load_policy
from auditor.schemas import CallMetadata, CallRecord, Speaker, TranscriptTurn

IST = timezone(timedelta(hours=5, minutes=30))
POLICY = load_policy(Path("policies/rbi_recovery_v1.json"))


def _make_call(dt: datetime, lender_type: str = "nbfc", **meta_overrides) -> CallRecord:
    meta = CallMetadata(
        call_id="test-call-1",
        lender_type=lender_type,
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
def test_exact_2027_calling_hour_boundaries(t: time, expected_violation: bool) -> None:
    dt = datetime(2027, 1, 1, t.hour, t.minute, t.second, tzinfo=IST)
    findings = evaluate_deterministic_rules(_make_call(dt, lender_type="nbfc"), POLICY)
    rule_ids = {f.rule_id for f in findings}
    assert ("CALL_HOURS_2027" in rule_ids) is expected_violation


def test_effective_date_flip_mfi_pre_vs_post_2027() -> None:
    # 08:30 on 2026-12-31 is illegal for MFI (09:00-18:00), legal on 2027-01-01 (08:00-19:00)
    pre_2027 = datetime(2026, 12, 31, 8, 30, 0, tzinfo=IST)
    post_2027 = datetime(2027, 1, 1, 8, 30, 0, tzinfo=IST)

    pre_ids = {f.rule_id for f in evaluate_deterministic_rules(_make_call(pre_2027, lender_type="mfi"), POLICY)}
    post_ids = {f.rule_id for f in evaluate_deterministic_rules(_make_call(post_2027, lender_type="mfi"), POLICY)}

    assert "CALL_HOURS_MFI_PRE_2027" in pre_ids
    assert "CALL_HOURS_2027" not in pre_ids
    assert "CALL_HOURS_2027" not in post_ids


@given(st.times())
def test_property_all_seconds_of_day_2027(t: time) -> None:
    dt = datetime(2027, 1, 15, t.hour, t.minute, t.second, tzinfo=IST)
    findings = evaluate_deterministic_rules(_make_call(dt, lender_type="commercial_bank"), POLICY)
    flagged = any(f.rule_id == "CALL_HOURS_2027" for f in findings)
    expected = not (time(8, 0, 0) <= t.replace(microsecond=0) <= time(19, 0, 0))
    assert flagged is expected