from datetime import datetime, timedelta, timezone
from pathlib import Path

from auditor.benchmarks import compute_calibration_metrics, run_burst_chaos_benchmark
from auditor.rules import load_policy

IST = timezone(timedelta(hours=5, minutes=30))
POLICY = load_policy(Path("policies/rbi_recovery_v1.json"))


def test_calibration_metrics_perfect_vs_imperfect() -> None:
    perfect = compute_calibration_metrics([0, 0, 1, 1], [0.0, 0.0, 1.0, 1.0], n_bins=5)
    assert perfect["brier_score"] == 0.0
    assert perfect["ece"] == 0.0

    noisy = compute_calibration_metrics([0, 1, 0, 1], [0.2, 0.8, 0.4, 0.6], n_bins=5)
    assert 0.0 < noisy["brier_score"] < 0.25
    assert noisy["ece"] >= 0.0


def test_burst_chaos_benchmark_preserves_all_invariants(tmp_path: Path) -> None:
    templates = [
        {
            "metadata": {
                "call_id": "tpl-1",
                "lender_type": "nbfc",
                "call_start_ist": datetime(2027, 1, 15, 11, 0, 0, tzinfo=IST).isoformat(),
                "mean_asr_confidence": 0.94,
            },
            "turns": [
                {
                    "turn_index": 0,
                    "speaker": "agent",
                    "text": "Hello, this call is being recorded. Can you confirm your name?",
                    "asr_confidence": 0.94,
                    "timestamp_offset_sec": 0.0,
                }
            ],
        }
    ]

    res = run_burst_chaos_benchmark(
        template_records=templates,
        policy=POLICY,
        db_path=tmp_path / "burst.db",
        unique_calls=150,
        duplicate_rate=0.25,
        chaos_rate=0.10,
        workers=8,
    )

    assert res["idempotency_ok"] is True
    assert res["stored_rows"] == 150
    assert res["ledger_ok"] is True
    assert res["chaos_slipped_as_pass"] == 0