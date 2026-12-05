from __future__ import annotations
from auditor.normalizer import normalize_text
from auditor.pii_guard import evaluate_pii, redact_pii
import hashlib
import json
from collections import deque
from datetime import datetime, timezone
from typing import Any, Callable, Optional

from pydantic import ValidationError

from auditor.rules import compute_policy_hash, evaluate_deterministic_rules
from auditor.schemas import (
    AuditVerdict,
    CallRecord,
    Evidence,
    Finding,
    Severity,
    VerdictStatus,
)

REQUIRED_SAFETY_METADATA = {"prior_calls_last_24h", "suppression_active", "borrower_avoid_windows"}


class ReviewQueue:
    """Bounded for low/medium items; high/critical items are never dropped."""

    def __init__(self, max_low_priority: int = 100) -> None:
        self.max_low_priority = max_low_priority
        self.high_priority: list[AuditVerdict] = []
        self.low_priority: deque[AuditVerdict] = deque(maxlen=max_low_priority)
        self.dropped_low_priority: int = 0

    def enqueue(self, verdict: AuditVerdict) -> None:
        is_high = any(
            f.severity in (Severity.HIGH, Severity.CRITICAL) for f in verdict.findings
        )
        if is_high:
            self.high_priority.append(verdict)
        else:
            if len(self.low_priority) == self.max_low_priority:
                self.dropped_low_priority += 1
            self.low_priority.append(verdict)


def _deterministic_sample(call_id: str, policy_version: str, rate: float) -> bool:
    if rate <= 0.0:
        return False
    digest = hashlib.sha256(f"{call_id}:{policy_version}".encode("utf-8")).digest()
    bucket = int.from_bytes(digest[:4], "big") / 0xFFFFFFFF
    return bucket < rate


def _compute_input_hash(raw_record: dict[str, Any] | CallRecord) -> str:
    payload = (
        raw_record.model_dump(mode="json")
        if isinstance(raw_record, CallRecord)
        else raw_record
    )
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def audit_call(
    raw_record: dict[str, Any] | CallRecord,
    policy: dict[str, Any],
    semantic_fn: Optional[Callable[[CallRecord], tuple[list[Finding], list[str]]]] = None,
    sample_rate: float = 0.05,
) -> AuditVerdict:
    policy_version = str(policy["policy_version"])
    policy_hash = compute_policy_hash(policy)
    now_utc = datetime.now(timezone.utc)
    input_hash = _compute_input_hash(raw_record)

    # 0. Fail closed if safety metadata fields are omitted (distinguishes omitted from explicit 0/False/[])
    if isinstance(raw_record, dict):
        meta_dict = raw_record.get("metadata")
        if isinstance(meta_dict, dict):
            missing_safety = sorted(REQUIRED_SAFETY_METADATA - set(meta_dict.keys()))
            if missing_safety:
                return AuditVerdict(
                    call_id=str(meta_dict.get("call_id", "UNKNOWN")),
                    policy_version=policy_version,
                    policy_hash=policy_hash,
                    status=VerdictStatus.NEEDS_REVIEW,
                    input_hash=input_hash,
                    findings=[
                        Finding(
                            rule_id="FAIL_CLOSED_MISSING_SAFETY_METADATA",
                            citation="SYSTEM_INVARIANT",
                            severity=Severity.HIGH,
                            source="fail_closed",
                            message=f"Required safety metadata omitted: {', '.join(missing_safety)}",
                            evidence=Evidence(
                                source_type="metadata_field",
                                metadata_field=missing_safety[0],
                                excerpt=f"missing={','.join(missing_safety)}",
                            ),
                        )
                    ],
                    review_reasons=["missing_safety_metadata"],
                    audited_at_utc=now_utc,
                )

    # 1. Validate schema (fail closed)
    try:
        record = (
            raw_record
            if isinstance(raw_record, CallRecord)
            else CallRecord.model_validate(raw_record)
        )
    except (ValidationError, Exception) as exc:
        raw_id = (
            raw_record.get("metadata", {}).get("call_id", "UNKNOWN")
            if isinstance(raw_record, dict)
            else "UNKNOWN"
        )
        return AuditVerdict(
            call_id=str(raw_id),
            policy_version=policy_version,
            policy_hash=policy_hash,
            status=VerdictStatus.NEEDS_REVIEW,
            input_hash=input_hash,
            findings=[
                Finding(
                    rule_id="FAIL_CLOSED_SCHEMA",
                    citation="SYSTEM_INVARIANT",
                    severity=Severity.HIGH,
                    source="fail_closed",
                    message=f"Schema validation failed: {type(exc).__name__}",
                    evidence=Evidence(
                        source_type="system_error",
                        excerpt=str(exc)[:200],
                    ),
                )
            ],
            review_reasons=["schema_validation_error"],
            audited_at_utc=now_utc,
        )

    # 2. Check ASR confidence floor (fail closed)
    min_asr = float(policy.get("min_asr_confidence", 0.75))
    if record.metadata.mean_asr_confidence < min_asr:
        return AuditVerdict(
            call_id=record.metadata.call_id,
            policy_version=policy_version,
            policy_hash=policy_hash,
            status=VerdictStatus.NEEDS_REVIEW,
            input_hash=input_hash,
            findings=[
                Finding(
                    rule_id="FAIL_CLOSED_LOW_ASR",
                    citation="SYSTEM_INVARIANT",
                    severity=Severity.HIGH,
                    source="fail_closed",
                    message=f"Mean ASR confidence {record.metadata.mean_asr_confidence:.2f} below floor {min_asr:.2f}.",
                    evidence=Evidence(
                        source_type="metadata_field",
                        metadata_field="mean_asr_confidence",
                        excerpt=f"mean_asr_confidence={record.metadata.mean_asr_confidence}",
                    ),
                )
            ],
            review_reasons=["low_asr_confidence"],
            audited_at_utc=now_utc,
        )

    # 3. Deterministic rules + optional semantic classifier (fail closed on runtime error)
    # 3. Stage 0 normalization + PII guard + Deterministic rules + Semantic classifier (fail closed)
    try:
        normalized_turns = [
            t.model_copy(update={"text": normalize_text(t.text)}) for t in record.turns
        ]
        normalized_record = record.model_copy(update={"turns": normalized_turns})

        findings = evaluate_pii(record)
        findings.extend(evaluate_deterministic_rules(normalized_record, policy))
        review_reasons: list[str] = []
        if semantic_fn is not None:
            sem_findings, sem_reasons = semantic_fn(normalized_record)
            findings.extend(sem_findings)
            review_reasons.extend(sem_reasons)

        # Guarantee zero raw PII at rest in SQLite ledger or HTML report
        redacted_findings: list[Finding] = []
        for f in findings:
            new_ev = (
                f.evidence.model_copy(update={"excerpt": redact_pii(f.evidence.excerpt)})
                if f.evidence and f.evidence.excerpt
                else f.evidence
            )
            redacted_findings.append(
                f.model_copy(update={"message": redact_pii(f.message), "evidence": new_ev})
            )
        findings = redacted_findings
    except Exception as exc:
        return AuditVerdict(
            call_id=record.metadata.call_id,
            policy_version=policy_version,
            policy_hash=policy_hash,
            status=VerdictStatus.NEEDS_REVIEW,
            input_hash=input_hash,
            findings=[
                Finding(
                    rule_id="FAIL_CLOSED_RUNTIME",
                    citation="SYSTEM_INVARIANT",
                    severity=Severity.HIGH,
                    source="fail_closed",
                    message=f"Runtime error during evaluation: {type(exc).__name__}",
                    evidence=Evidence(
                        source_type="system_error",
                        excerpt=str(exc)[:200],
                    ),
                )
            ],
            review_reasons=["runtime_exception"],
            audited_at_utc=now_utc,
        )

    # 4. Route verdict
    if findings:
        status = VerdictStatus.VIOLATION
    elif review_reasons:
        status = VerdictStatus.NEEDS_REVIEW
    else:
        status = VerdictStatus.PASS

    sampled = status == VerdictStatus.PASS and _deterministic_sample(
        record.metadata.call_id, policy_version, sample_rate
    )

    return AuditVerdict(
        call_id=record.metadata.call_id,
        policy_version=policy_version,
        policy_hash=policy_hash,
        status=status,
        input_hash=input_hash,
        findings=findings,
        review_reasons=review_reasons,
        sampled_for_audit=sampled,
        audited_at_utc=now_utc,
    )