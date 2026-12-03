from datetime import date
from pathlib import Path

from auditor.replay import compute_policy_diff
from auditor.rules import load_policy

POLICY = load_policy(Path("policies/rbi_recovery_v1.json"))


def test_policy_diff_pre_vs_post_2027() -> None:
    calls = [
        # 1. Microfinance loan at 08:30: illegal pre-2027 (09:00-18:00), legal post-2027 (08:00-19:00)
        {
            "metadata": {
                "call_id": "diff-mfi-0830",
                "lender_type": "mfi",
                "loan_type": "microfinance",
                "call_start_ist": "2026-12-31T08:30:00+05:30",
                "prior_calls_last_24h": 0,
                "suppression_active": False,
                "borrower_avoid_windows": [],
                "mean_asr_confidence": 0.95,
            },
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "Hello, this call is being recorded. Can you confirm your name?",
                    "asr_confidence": 0.95,
                    "timestamp_offset_sec": 0.0,
                }
            ],
        },
        # 2. NBFC standard loan at 14:30 inside borrower avoid window:
        #    PASS pre-2027 (avoid-window rule not active yet), VIOLATION on 2027-01-01
        {
            "metadata": {
                "call_id": "diff-nbfc-avoid-1430",
                "lender_type": "nbfc",
                "loan_type": "standard",
                "call_start_ist": "2026-12-31T14:30:00+05:30",
                "prior_calls_last_24h": 0,
                "suppression_active": False,
                "borrower_avoid_windows": [["14:00", "15:00"]],
                "mean_asr_confidence": 0.95,
            },
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "Hello, this call is being recorded. Can you confirm your name?",
                    "asr_confidence": 0.95,
                    "timestamp_offset_sec": 0.0,
                }
            ],
        },
    ]

    result = compute_policy_diff(
        calls,
        POLICY,
        date_before=date(2026, 12, 31),
        date_after=date(2027, 1, 1),
    )

    assert result["total_calls"] == 2
    assert result["flipped_to_pass"] == 1
    assert result["flipped_to_violation"] == 1
    assert result["changed_total"] == 2