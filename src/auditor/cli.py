from __future__ import annotations

import json
import re
from datetime import date
from pathlib import Path

from auditor.benchmarks import compute_calibration_metrics, run_burst_chaos_benchmark
from auditor.classifier import SemanticViolationClassifier, clopper_pearson_lower_bound
from auditor.data_gen import generate_training_data
from auditor.ledger import AuditLedger
from auditor.replay import compute_policy_diff
from auditor.report import generate_html_report
from auditor.router import ReviewQueue, audit_call
from auditor.rules import load_policy
from auditor.schemas import VerdictStatus

NAIVE_KEYWORD_PATTERN = re.compile(
    r"\b(police|arrest|warrant|jail|fraud|thief|seize|court|otp|pin|cvv)\b",
    re.IGNORECASE,
)


def _keyword_baseline_flags(raw_record: dict) -> bool:
    for turn in raw_record.get("turns", []):
        if turn.get("speaker") == "agent" and NAIVE_KEYWORD_PATTERN.search(turn.get("text", "")):
            return True
    return False


def main() -> None:
    policy = load_policy(Path("policies/rbi_recovery_v1.json"))
    holdout_items = json.loads(Path("data/sample_adversarial.json").read_text(encoding="utf-8"))
    raw_records = [item["record"] for item in holdout_items]

    # 1. Train offline calibrated classifier on seeded synthetic data
    texts, labels = generate_training_data(seed=42, n_per_class=250)
    clf = SemanticViolationClassifier().fit(texts, labels)

    # 2. Audit holdout set & persist to hash-chained SQLite ledger
    out_dir = Path("output")
    out_dir.mkdir(exist_ok=True)
    db_path = out_dir / "audit_ledger.db"
    if db_path.exists():
        db_path.unlink()
    ledger = AuditLedger(db_path)
    queue = ReviewQueue(max_low_priority=100)

    verdicts = []
    total_violations = 0
    caught = 0
    confident_misses = 0
    kw_caught = 0
    kw_misses = 0

    cal_y_true: list[int] = []
    cal_y_prob: list[float] = []

    for item in holdout_items:
        raw = item["record"]
        v = audit_call(raw, policy, semantic_fn=clf.evaluate_call)
        ledger.append(v)
        if v.status == VerdictStatus.NEEDS_REVIEW or v.sampled_for_audit:
            queue.enqueue(v)
        verdicts.append(v)

        # Max semantic probability across agent turns for calibration curve
        agent_probs = [
            clf.predict_proba_violation(t["text"])
            for t in raw.get("turns", [])
            if t.get("speaker") == "agent"
        ]
        if agent_probs:
            is_sem = item.get("expected_semantic_violation", False)
            cal_y_true.append(1 if is_sem else 0)
            cal_y_prob.append(max(agent_probs))

        kw_flagged = _keyword_baseline_flags(raw)
        if item["expected_violation"]:
            total_violations += 1
            if v.status in (VerdictStatus.VIOLATION, VerdictStatus.NEEDS_REVIEW):
                caught += 1
            else:
                confident_misses += 1

            if kw_flagged:
                kw_caught += 1
            else:
                kw_misses += 1

    # 3. Calibration metrics (Brier Score & ECE)
    calibration = compute_calibration_metrics(cal_y_true, cal_y_prob, n_bins=5)

    # 4. Time-Travel Policy Diff (Pre-2027 vs. Post-Jan 1, 2027)
    policy_diff = compute_policy_diff(
        raw_records,
        policy,
        date_before=date(2026, 12, 31),
        date_after=date(2027, 1, 1),
        semantic_fn=clf.evaluate_call,
    )

    # 5. 8-Worker Multi-Threaded Burst & Chaos Benchmark (1,000 unique + 20% retries + 5% chaos)
    burst = run_burst_chaos_benchmark(
        template_records=raw_records,
        policy=policy,
        db_path=out_dir / "burst_ledger.db",
        semantic_fn=clf.evaluate_call,
        unique_calls=1000,
        duplicate_rate=0.20,
        chaos_rate=0.05,
        workers=8,
    )

    benchmarks = {
        "caught": caught,
        "total_violations": total_violations,
        "lower_bound_95": clopper_pearson_lower_bound(caught, total_violations),
        "confident_misses": confident_misses,
        "kw_caught": kw_caught,
        "kw_lower_bound_95": clopper_pearson_lower_bound(kw_caught, total_violations),
        "kw_misses": kw_misses,
        "calibration": calibration,
        "burst": burst,
    }

    ledger_ok, head = ledger.verify_chain()
    report_path = generate_html_report(
        verdicts=verdicts,
        raw_records=raw_records,
        benchmarks=benchmarks,
        policy_diff=policy_diff,
        ledger_ok=ledger_ok,
        ledger_head=head,
        output_path=out_dir / "report.html",
    )

    print(f"[auditor]  policy={policy['policy_version']} audited={len(verdicts)} ledger_ok={ledger_ok}")
    print(
        f"[burst]    workers={burst['workers']} requests={burst['total_requests']} "
        f"throughput={burst['throughput_cps']} calls/sec | p50={burst['p50_ms']}ms | p99={burst['p99_ms']}ms | "
        f"idempotency_ok={burst['idempotency_ok']} chaos_slipped={burst['chaos_slipped_as_pass']}"
    )
    print(
        f"[system]   caught={caught}/{total_violations} "
        f"(95% lower bound={benchmarks['lower_bound_95']:.1%}) | confident_misses={confident_misses}"
    )
    print(
        f"[baseline] keyword-only caught={kw_caught}/{total_violations} "
        f"(95% lower bound={benchmarks['kw_lower_bound_95']:.1%}) | misses={kw_misses}"
    )
    print(
        f"[calib]    brier={calibration['brier_score']} | ece={calibration['ece']}"
    )
    print(
        f"[diff]     2026-12-31 -> 2027-01-01: flipped_to_violation={policy_diff['flipped_to_violation']} "
        f"flipped_to_pass={policy_diff['flipped_to_pass']}"
    )
    print(f"[report]   written to {report_path}")


if __name__ == "__main__":
    main()