from __future__ import annotations

import argparse
import json
import re
import sys
from datetime import date
from pathlib import Path
from typing import Any

from auditor.benchmarks import compute_calibration_metrics, run_burst_chaos_benchmark
from auditor.classifier import SemanticViolationClassifier, clopper_pearson_lower_bound
from auditor.data_gen import generate_training_data
from auditor.ledger import AuditLedger, IdempotencyConflictError
from auditor.replay import compute_policy_diff
from auditor.report import generate_html_report
from auditor.router import ReviewQueue, audit_call
from auditor.rules import evaluate_pre_dial, load_policy
from auditor.schemas import CallMetadata, VerdictStatus

NAIVE_KEYWORD_PATTERN = re.compile(
    r"\b(police|arrest|warrant|jail|fraud|thief|seize|court|otp|pin|cvv)\b",
    re.IGNORECASE,
)

REQUIRED_PRE_DIAL_FIELDS = {"prior_calls_last_24h", "suppression_active"}


def _keyword_baseline_flags(raw_record: dict) -> bool:
    for turn in raw_record.get("turns", []):
        if turn.get("speaker") == "agent" and NAIVE_KEYWORD_PATTERN.search(turn.get("text", "")):
            return True
    return False


def _train_default_classifier() -> SemanticViolationClassifier:
    texts, labels = generate_training_data(seed=42, n_per_class=250)
    return SemanticViolationClassifier().fit(texts, labels)


def clopper_pearson_upper_bound_zero(n: int, alpha: float = 0.05) -> float:
    """Exact one-sided (1 - alpha) upper bound when 0 events are observed in n trials."""
    if n <= 0:
        return 1.0
    return 1.0 - (alpha ** (1.0 / n))


def cmd_validate_policy(policy_path: Path) -> int:
    try:
        policy = load_policy(policy_path)
    except Exception as exc:
        print(f"[validate-policy] INVALID: {exc}", file=sys.stderr)
        return 1
    print(
        f"[validate-policy] OK: version={policy['policy_version']} "
        f"rules={len(policy['rules'])}"
    )
    return 0


def cmd_pre_dial(jsonl_path: Path, policy_path: Path) -> int:
    policy = load_policy(policy_path)
    allowed_count = 0
    blocked_count = 0

    for line_no, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            raw = json.loads(line)
            meta_dict = raw.get("metadata", raw) if isinstance(raw, dict) else {}
            missing = sorted(REQUIRED_PRE_DIAL_FIELDS - set(meta_dict.keys()))
            if missing:
                blocked_count += 1
                print(
                    f"[pre-dial] BLOCK  call_id={meta_dict.get('call_id', f'line-{line_no}')} "
                    f"reasons=FAIL_CLOSED_MISSING_FIELDS ({', '.join(missing)})"
                )
                continue
            meta = CallMetadata.model_validate(meta_dict)
            allowed, findings = evaluate_pre_dial(meta, policy)
            if allowed:
                allowed_count += 1
                print(f"[pre-dial] ALLOW  call_id={meta.call_id}")
            else:
                blocked_count += 1
                reasons = ", ".join(f.rule_id for f in findings)
                print(f"[pre-dial] BLOCK  call_id={meta.call_id} reasons={reasons}")
        except Exception as exc:
            blocked_count += 1
            print(f"[pre-dial] BLOCK  line={line_no} reasons=FAIL_CLOSED_SCHEMA ({type(exc).__name__})")

    print(f"[pre-dial] summary: allowed={allowed_count} blocked={blocked_count}")
    return 0


def cmd_audit_file(jsonl_path: Path, policy_path: Path, out_dir: Path) -> int:
    policy = load_policy(policy_path)
    clf = _train_default_classifier()

    out_dir.mkdir(parents=True, exist_ok=True)
    db_path = out_dir / "file_audit_ledger.db"
    if db_path.exists():
        db_path.unlink()
    ledger = AuditLedger(db_path)
    verdicts_out = out_dir / "audit_verdicts.jsonl"

    counts = {VerdictStatus.PASS: 0, VerdictStatus.VIOLATION: 0, VerdictStatus.NEEDS_REVIEW: 0}
    conflicts = 0
    written_lines: list[str] = []

    for line_no, line in enumerate(jsonl_path.read_text(encoding="utf-8").splitlines(), start=1):
        if not line.strip():
            continue
        try:
            raw: Any = json.loads(line)
        except json.JSONDecodeError:
            raw = {"metadata": {"call_id": f"malformed-line-{line_no}"}}

        v = audit_call(raw, policy, semantic_fn=clf.evaluate_call)
        try:
            ledger.append(v)
        except IdempotencyConflictError as exc:
            conflicts += 1
            print(f"[audit] CONFLICT line={line_no}: {exc}", file=sys.stderr)
            ledger.record_conflict(v, str(exc))
            v = v.model_copy(
                update={
                    "status": VerdictStatus.NEEDS_REVIEW,
                    "review_reasons": [*v.review_reasons, "idempotency_conflict"],
                }
            )

        counts[v.status] += 1
        written_lines.append(v.model_dump_json())

    verdicts_out.write_text("\n".join(written_lines) + ("\n" if written_lines else ""), encoding="utf-8")
    ledger_ok, head = ledger.verify_chain(check_anchor=True)

    print(
        f"[audit] file={jsonl_path} total={sum(counts.values())} "
        f"pass={counts[VerdictStatus.PASS]} violation={counts[VerdictStatus.VIOLATION]} "
        f"needs_review={counts[VerdictStatus.NEEDS_REVIEW]} conflicts={conflicts} "
        f"ledger_ok={ledger_ok} head={head[:16]}"
    )
    print(f"[audit] verdicts written to {verdicts_out}")
    return 0


def cmd_explain(call_id: str, db_path: Path) -> int:
    if not db_path.exists():
        print(f"[explain] Ledger not found at {db_path}. Run demo or audit first.", file=sys.stderr)
        return 1
    ledger = AuditLedger(db_path)
    row = ledger.get_by_call_id(call_id)
    if row is None:
        print(f"[explain] call_id={call_id} not found in {db_path}", file=sys.stderr)
        return 1

    payload = row["payload"]
    print(f"Call ID        : {row['call_id']}")
    print(f"Verdict        : {row['status'].upper()}")
    print(f"Policy Version : {row['policy_version']}")
    print(f"Input Hash     : {row['input_hash']}")
    print(f"Ledger Hash    : {row['record_hash']} (seq={row['seq']})")
    print(f"Prev Hash      : {row['prev_hash']}")
    findings = payload.get("findings", [])
    print(f"Findings ({len(findings)})  :")
    for f in findings:
        ev = f.get("evidence", {})
        loc = f"turn={ev['turn_index']}" if ev.get("turn_index") is not None else f"field={ev.get('metadata_field')}"
        print(f"  - [{f['severity'].upper()}] {f['rule_id']} ({f['citation']}) | {loc} | \"{ev.get('excerpt', '')}\"")
    reasons = payload.get("review_reasons", [])
    if reasons:
        print(f"Review Reasons : {', '.join(reasons)}")
    return 0


def cmd_demo(policy_path: Path, out_dir: Path) -> int:
    policy = load_policy(policy_path)
    holdout_items = json.loads(Path("data/sample_adversarial.json").read_text(encoding="utf-8"))
    raw_records = [item["record"] for item in holdout_items]

    clf = _train_default_classifier()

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

    calibration = compute_calibration_metrics(cal_y_true, cal_y_prob, n_bins=5)
    policy_diff = compute_policy_diff(
        raw_records,
        policy,
        date_before=date(2026, 12, 31),
        date_after=date(2027, 1, 1),
        semantic_fn=clf.evaluate_call,
    )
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

    sem_total = sum(1 for item in holdout_items if item.get("expected_semantic_violation"))
    sem_caught = sum(
        1 for item, v in zip(holdout_items, verdicts)
        if item.get("expected_semantic_violation") and v.status in (VerdictStatus.VIOLATION, VerdictStatus.NEEDS_REVIEW)
    )
    det_total = total_violations - sem_total
    det_caught = caught - sem_caught
    clean_items = [(item, v) for item, v in zip(holdout_items, verdicts) if item.get("category") == "clean_compliant"]
    clean_fp = sum(1 for _, v in clean_items if v.status != VerdictStatus.PASS)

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

    ledger_ok, head = ledger.verify_chain(check_anchor=True)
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
        f"[split]    deterministic={det_caught}/{det_total} | "
        f"semantic={sem_caught}/{sem_total} (95% LB={clopper_pearson_lower_bound(sem_caught, sem_total):.1%}) | "
        f"clean_fp={clean_fp}/{len(clean_items)} (95% UB={clopper_pearson_upper_bound_zero(len(clean_items)):.1%})"
    )
    print(
        f"[baseline] keyword-only caught={kw_caught}/{total_violations} "
        f"(95% lower bound={benchmarks['kw_lower_bound_95']:.1%}) | misses={kw_misses}"
    )
    print(f"[calib]    brier={calibration['brier_score']} | ece={calibration['ece']}")
    print(
        f"[diff]     2026-12-31 -> 2027-01-01: flipped_to_violation={policy_diff['flipped_to_violation']} "
        f"flipped_to_pass={policy_diff['flipped_to_pass']}"
    )
    print(f"[report]   written to {report_path}")
    return 0


def main(argv: list[str] | None = None) -> None:
    parser = argparse.ArgumentParser(prog="auditor", description="AI Voice Agent Safety & Invariant Auditor")
    parser.add_argument("--policy", type=Path, default=Path("policies/rbi_recovery_v1.json"))
    parser.add_argument("--out-dir", type=Path, default=Path("output"))

    sub = parser.add_subparsers(dest="command")
    sub.add_parser("demo", help="Run full dev-set evaluation, burst benchmark, and HTML report")

    p_audit = sub.add_parser("audit", help="Audit an out-of-sample JSONL file")
    p_audit.add_argument("file", type=Path, help="Path to JSONL file of call records")

    p_predial = sub.add_parser("pre-dial", help="Run pre-dial compliance gate on a JSONL file")
    p_predial.add_argument("file", type=Path, help="Path to JSONL file of call metadata/records")

    p_val = sub.add_parser("validate-policy", help="Validate a policy JSON file")
    p_val.add_argument("policy_file", type=Path, help="Path to policy JSON file")

    p_explain = sub.add_parser("explain", help="Inspect a stored verdict, evidence, and ledger hash by call_id")
    p_explain.add_argument("call_id", type=str, help="Call ID to inspect")
    p_explain.add_argument("--db", type=Path, default=Path("output/audit_ledger.db"), help="Path to SQLite ledger")

    args = parser.parse_args(argv)

    if args.command == "validate-policy":
        code = cmd_validate_policy(args.policy_file)
    elif args.command == "pre-dial":
        code = cmd_pre_dial(args.file, args.policy)
    elif args.command == "audit":
        code = cmd_audit_file(args.file, args.policy, args.out_dir)
    elif args.command == "explain":
        code = cmd_explain(args.call_id, args.db)
    else:
        code = cmd_demo(args.policy, args.out_dir)

    if code != 0:
        sys.exit(code)


if __name__ == "__main__":
    main()