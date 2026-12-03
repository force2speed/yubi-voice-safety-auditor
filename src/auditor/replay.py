from __future__ import annotations

from copy import deepcopy
from dataclasses import dataclass
from datetime import date, datetime
from typing import Any, Callable, Optional

from auditor.router import audit_call
from auditor.schemas import CallRecord, Finding, VerdictStatus


@dataclass(frozen=True)
class PolicyDiffItem:
    call_id: str
    lender_type: str
    call_time_ist: str
    status_before: str
    status_after: str
    rules_before: list[str]
    rules_after: list[str]


def _shift_call_date(raw_record: dict[str, Any], target_date: date) -> dict[str, Any]:
    cloned = deepcopy(raw_record)
    meta = cloned.get("metadata", {})
    raw_ts = meta.get("call_start_ist")
    if isinstance(raw_ts, str):
        dt = datetime.fromisoformat(raw_ts)
        shifted = dt.replace(year=target_date.year, month=target_date.month, day=target_date.day)
        meta["call_start_ist"] = shifted.isoformat()
    return cloned


def compute_policy_diff(
    raw_records: list[dict[str, Any]],
    policy: dict[str, Any],
    date_before: date,
    date_after: date,
    semantic_fn: Optional[Callable[[CallRecord], tuple[list[Finding], list[str]]]] = None,
) -> dict[str, Any]:
    flipped_to_violation = 0
    flipped_to_pass = 0
    unchanged = 0
    diffs: list[PolicyDiffItem] = []

    for raw in raw_records:
        rec_a = _shift_call_date(raw, date_before)
        rec_b = _shift_call_date(raw, date_after)

        v_a = audit_call(rec_a, policy, semantic_fn=semantic_fn, sample_rate=0.0)
        v_b = audit_call(rec_b, policy, semantic_fn=semantic_fn, sample_rate=0.0)

        rules_a = sorted({f.rule_id for f in v_a.findings})
        rules_b = sorted({f.rule_id for f in v_b.findings})

        if v_a.status != v_b.status or rules_a != rules_b:
            if v_a.status != VerdictStatus.VIOLATION and v_b.status == VerdictStatus.VIOLATION:
                flipped_to_violation += 1
            elif v_a.status == VerdictStatus.VIOLATION and v_b.status == VerdictStatus.PASS:
                flipped_to_pass += 1

            meta = raw.get("metadata", {})
            raw_ts = meta.get("call_start_ist", "")
            time_str = datetime.fromisoformat(raw_ts).strftime("%H:%M:%S") if raw_ts else "N/A"

            diffs.append(
                PolicyDiffItem(
                    call_id=v_a.call_id,
                    lender_type=str(meta.get("lender_type", "unknown")),
                    call_time_ist=time_str,
                    status_before=v_a.status.value,
                    status_after=v_b.status.value,
                    rules_before=rules_a,
                    rules_after=rules_b,
                )
            )
        else:
            unchanged += 1

    return {
        "date_before": date_before.isoformat(),
        "date_after": date_after.isoformat(),
        "total_calls": len(raw_records),
        "flipped_to_violation": flipped_to_violation,
        "flipped_to_pass": flipped_to_pass,
        "changed_total": len(diffs),
        "unchanged": unchanged,
        "diffs": diffs,
    }