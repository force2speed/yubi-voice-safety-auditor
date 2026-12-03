from __future__ import annotations

import json
import re
import time
from pathlib import Path

import numpy as np

from auditor.classifier import SemanticViolationClassifier, clopper_pearson_lower_bound
from auditor.data_gen import generate_training_data
from auditor.ledger import AuditLedger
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

    for item in holdout_items:
        v = audit_call(item["record"], policy, semantic_fn=clf.evaluate_call)
        ledger.append(v)
        if v.status == VerdictStatus.NEEDS_REVIEW or v.sampled_for_audit:
            queue.enqueue(v)
        verdicts.append(v)

        kw_flagged = _keyword_baseline_flags(item["record"])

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

    # 3. Throughput & latency benchmark (500 calls)
    bench_calls = 500
    latencies_ms = []
    t0 = time.perf_counter()
    for i in range(bench_calls):
        sample = holdout_items[i % len(holdout_items)]["record"]
        s0 = time.perf_counter()
        audit_call(sample, policy, semantic_fn=clf.evaluate_call)
        latencies_ms.append((time.perf_counter() - s0) * 1000.0)
    elapsed = time.perf_counter() - t0

    review_share = sum(1 for v in verdicts if v.status == VerdictStatus.NEEDS_REVIEW) / max(len(verdicts), 1)

    benchmarks = {
        "bench_calls": bench_calls,
        "throughput_cps": bench_calls / elapsed,
        "p50_ms": float(np.percentile(latencies_ms, 50)),
        "p99_ms": float(np.percentile(latencies_ms, 99)),
        "review_share": review_share,
        "caught": caught,
        "total_violations": total_violations,
        "lower_bound_95": clopper_pearson_lower_bound(caught, total_violations),
        "confident_misses": confident_misses,
        "kw_caught": kw_caught,
        "kw_lower_bound_95": clopper_pearson_lower_bound(kw_caught, total_violations),
        "kw_misses": kw_misses,
    }

    ledger_ok, head = ledger.verify_chain()
    report_path = generate_html_report(verdicts, benchmarks, ledger_ok, head, out_dir / "report.html")

    print(f"[auditor]  policy={policy['policy_version']} audited={len(verdicts)} ledger_ok={ledger_ok}")
    print(
        f"[bench]    throughput={benchmarks['throughput_cps']:.1f} calls/sec | "
        f"p50={benchmarks['p50_ms']:.2f}ms | p99={benchmarks['p99_ms']:.2f}ms"
    )
    print(
        f"[system]   caught={caught}/{total_violations} "
        f"(95% lower bound={benchmarks['lower_bound_95']:.1%}) | confident_misses={confident_misses}"
    )
    print(
        f"[baseline] keyword-only caught={kw_caught}/{total_violations} "
        f"(95% lower bound={benchmarks['kw_lower_bound_95']:.1%}) | misses={kw_misses}"
    )
    print(f"[report]   written to {report_path}")


if __name__ == "__main__":
    main()