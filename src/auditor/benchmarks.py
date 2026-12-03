from __future__ import annotations

import random
import time
from concurrent.futures import ThreadPoolExecutor
from copy import deepcopy
from pathlib import Path
from typing import Any, Callable, Optional

import numpy as np

from auditor.ledger import AuditLedger
from auditor.router import audit_call
from auditor.schemas import CallRecord, Finding, VerdictStatus


def compute_calibration_metrics(
    y_true: list[int], y_prob: list[float], n_bins: int = 5
) -> dict[str, Any]:
    """Compute Brier Score, Expected Calibration Error (ECE), and reliability bins."""
    if not y_true or len(y_true) != len(y_prob):
        return {"brier_score": 0.0, "ece": 0.0, "bins": []}

    yt = np.asarray(y_true, dtype=float)
    yp = np.asarray(y_prob, dtype=float)
    brier = float(np.mean((yp - yt) ** 2))

    edges = np.linspace(0.0, 1.0, n_bins + 1)
    ece = 0.0
    bins: list[dict[str, float | int]] = []

    for i in range(n_bins):
        lo, hi = edges[i], edges[i + 1]
        mask = (yp >= lo) & (yp <= hi if i == n_bins - 1 else yp < hi)
        count = int(np.sum(mask))
        if count > 0:
            avg_conf = float(np.mean(yp[mask]))
            avg_acc = float(np.mean(yt[mask]))
            ece += (count / len(yt)) * abs(avg_acc - avg_conf)
            bins.append(
                {
                    "bin_lo": round(float(lo), 2),
                    "bin_hi": round(float(hi), 2),
                    "count": count,
                    "avg_conf": round(avg_conf, 4),
                    "avg_acc": round(avg_acc, 4),
                }
            )
        else:
            bins.append(
                {
                    "bin_lo": round(float(lo), 2),
                    "bin_hi": round(float(hi), 2),
                    "count": 0,
                    "avg_conf": 0.0,
                    "avg_acc": 0.0,
                }
            )

    return {
        "brier_score": round(brier, 4),
        "ece": round(float(ece), 4),
        "bins": bins,
    }


def run_burst_chaos_benchmark(
    template_records: list[dict[str, Any]],
    policy: dict[str, Any],
    db_path: str | Path,
    semantic_fn: Optional[Callable[[CallRecord], tuple[list[Finding], list[str]]]] = None,
    unique_calls: int = 1000,
    duplicate_rate: float = 0.20,
    chaos_rate: float = 0.05,
    workers: int = 8,
    seed: int = 42,
) -> dict[str, Any]:
    """
    Hammer the auditor + SQLite WAL ledger with concurrent workers,
    duplicate retries, and injected malformed payloads.
    """
    rng = random.Random(seed)
    db = Path(db_path)
    if db.exists():
        db.unlink()
    ledger = AuditLedger(db)

    workload: list[dict[str, Any]] = []
    chaos_injected = 0

    for i in range(unique_calls):
        rec = deepcopy(template_records[i % len(template_records)])
        rec["metadata"]["call_id"] = f"burst-{i:05d}"

        # Inject malformed / low-ASR chaos
        if rng.random() < chaos_rate:
            chaos_injected += 1
            if i % 2 == 0:
                rec["metadata"]["mean_asr_confidence"] = 0.30
            else:
                rec = {"metadata": {"call_id": f"burst-{i:05d}"}}  # missing required fields

        workload.append(rec)

    # Add duplicate retries
    n_dups = int(unique_calls * duplicate_rate)
    duplicates = [deepcopy(rng.choice(workload)) for _ in range(n_dups)]
    workload.extend(duplicates)
    rng.shuffle(workload)

    latencies_ms: list[float] = []
    chaos_passed = 0

    def _process(raw: dict[str, Any]) -> tuple[float, bool]:
        s0 = time.perf_counter()
        v = audit_call(raw, policy, semantic_fn=semantic_fn, sample_rate=0.05)
        ledger.append(v)
        elapsed_ms = (time.perf_counter() - s0) * 1000.0
        # Check if an invalid/low-ASR call ever slipped through as PASS
        is_bad = "turns" not in raw or raw.get("metadata", {}).get("mean_asr_confidence", 1.0) < 0.75
        slipped = is_bad and v.status == VerdictStatus.PASS
        return elapsed_ms, slipped

    t0 = time.perf_counter()
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for lat, slipped in pool.map(_process, workload):
            latencies_ms.append(lat)
            if slipped:
                chaos_passed += 1
    total_sec = time.perf_counter() - t0

    ledger_ok, head = ledger.verify_chain()
    stored_count = ledger.count()

    return {
        "workers": workers,
        "unique_calls": unique_calls,
        "total_requests": len(workload),
        "duplicates_sent": n_dups,
        "chaos_injected": chaos_injected,
        "chaos_slipped_as_pass": chaos_passed,
        "stored_rows": stored_count,
        "idempotency_ok": stored_count == unique_calls,
        "ledger_ok": ledger_ok,
        "ledger_head": head,
        "throughput_cps": round(len(workload) / total_sec, 1),
        "p50_ms": round(float(np.percentile(latencies_ms, 50)), 2),
        "p99_ms": round(float(np.percentile(latencies_ms, 99)), 2),
    }