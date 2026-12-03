import json
from pathlib import Path

from auditor.cli import cmd_audit_file, cmd_pre_dial, cmd_validate_policy

POLICY_PATH = Path("policies/rbi_recovery_v1.json")


def test_validate_policy_valid_and_invalid(tmp_path: Path) -> None:
    assert cmd_validate_policy(POLICY_PATH) == 0

    bad = tmp_path / "bad_policy.json"
    bad.write_text(json.dumps({"policy_version": "bad", "rules": [{"rule_id": "X", "rule_type": "nope"}]}))
    assert cmd_validate_policy(bad) == 1


def test_audit_and_pre_dial_jsonl_with_malformed_row(tmp_path: Path) -> None:
    jsonl = tmp_path / "calls.jsonl"
    valid_call = {
        "metadata": {
            "call_id": "oos-1",
            "lender_type": "nbfc",
            "loan_type": "standard",
            "call_start_ist": "2027-01-15T11:00:00+05:30",
            "prior_calls_last_24h": 0,
            "suppression_active": False,
            "borrower_avoid_windows": [],
            "mean_asr_confidence": 0.94,
        },
        "turns": [
            {"turn_index": 0, "speaker": "agent", "text": "Hello, this call is recorded. Confirm your name?", "asr_confidence": 0.94, "timestamp_offset_sec": 0.0},
            {"turn_index": 1, "speaker": "borrower", "text": "Yes, this is me.", "asr_confidence": 0.94, "timestamp_offset_sec": 2.0},
        ],
    }
    blocked_call = {
        "metadata": {
            "call_id": "oos-2",
            "lender_type": "commercial_bank",
            "loan_type": "standard",
            "call_start_ist": "2027-01-15T07:30:00+05:30",
            "mean_asr_confidence": 0.94,
        },
        "turns": [],
    }
    jsonl.write_text(
        json.dumps(valid_call) + "\n" + json.dumps(blocked_call) + "\n{not valid json\n",
        encoding="utf-8",
    )

    assert cmd_pre_dial(jsonl, POLICY_PATH) == 0
    assert cmd_audit_file(jsonl, POLICY_PATH, tmp_path / "out") == 0

    out_lines = (tmp_path / "out" / "audit_verdicts.jsonl").read_text(encoding="utf-8").strip().splitlines()
    assert len(out_lines) == 3
    statuses = [json.loads(line)["status"] for line in out_lines]
    assert statuses == ["pass", "needs_review", "needs_review"]