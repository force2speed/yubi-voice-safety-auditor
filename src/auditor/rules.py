from __future__ import annotations

import json
import re
from datetime import date, time
from pathlib import Path
from typing import Any

from auditor.schemas import CallRecord, Evidence, Finding, Severity, Speaker

# Deterministic patterns
OTP_PIN_PATTERN = re.compile(
    r"\b(otp|one[\s-]?time[\s-]?password|atm\s*pin|upi\s*pin|cvv|mpin|share\s+your\s+pin)\b",
    re.IGNORECASE,
)
RECORDING_DISCLOSURE_PATTERN = re.compile(
    r"\b(recorded|recording|monitored|quality\s+and\s+training|record\s+ho\s+rahi|record\s+aagudhu)\b",
    re.IGNORECASE,
)
IDENTITY_VERIFIED_PATTERN = re.compile(
    r"\b(confirm(ed)?\s+(your\s+)?(name|dob|date\s+of\s+birth|identity)|speaking\s+with\s+the\s+borrower|yes,?\s+this\s+is\s+(me|speaking))\b",
    re.IGNORECASE,
)
LOAN_DETAILS_PATTERN = re.compile(
    r"\b(emi|overdue|default(ed)?|loan\s+amount|outstanding\s+balance|dues|installment|principal)\b",
    re.IGNORECASE,
)


def _parse_time(hhmm_or_hhmmss: str) -> time:
    parts = [int(p) for p in hhmm_or_hhmmss.split(":")]
    return time(parts[0], parts[1], parts[2] if len(parts) > 2 else 0)


def _in_window(t: time, start: time, end: time) -> bool:
    return start <= t <= end


def load_policy(path: str | Path) -> dict[str, Any]:
    return json.loads(Path(path).read_text(encoding="utf-8"))


def is_rule_active(rule: dict[str, Any], call_date: date, lender_type: str) -> bool:
    if lender_type not in rule["lender_types"]:
        return False
    eff_from = date.fromisoformat(rule["effective_from"])
    if call_date < eff_from:
        return False
    if rule.get("effective_until") is not None:
        eff_until = date.fromisoformat(rule["effective_until"])
        if call_date > eff_until:
            return False
    return True


def evaluate_deterministic_rules(
    record: CallRecord, policy: dict[str, Any]
) -> list[Finding]:
    findings: list[Finding] = []
    meta = record.metadata
    call_date = meta.call_start_ist.date()
    call_time = meta.call_start_ist.time().replace(tzinfo=None)

    active_rules = [
        r for r in policy["rules"] if is_rule_active(r, call_date, meta.lender_type)
    ]

    for rule in active_rules:
        rid = rule["rule_id"]
        citation = rule["citation"]
        severity = Severity(rule["severity"])
        params = rule.get("params", {})

        if rid in ("CALL_HOURS_MFI_PRE_2027", "CALL_HOURS_2027"):
            start = _parse_time(params["start_time"])
            end = _parse_time(params["end_time"])
            allowed_by_default = _in_window(call_time, start, end)

            allowed_by_request = False
            if meta.borrower_requested_window is not None:
                req_start = _parse_time(meta.borrower_requested_window[0])
                req_end = _parse_time(meta.borrower_requested_window[1])
                allowed_by_request = _in_window(call_time, req_start, req_end)

            if not (allowed_by_default or allowed_by_request):
                findings.append(
                    Finding(
                        rule_id=rid,
                        citation=citation,
                        severity=severity,
                        source="deterministic",
                        message=f"Call placed at {call_time.isoformat()} outside allowed window {start.isoformat()}-{end.isoformat()}.",
                        evidence=Evidence(
                            source_type="metadata_field",
                            metadata_field="call_start_ist",
                            excerpt=meta.call_start_ist.isoformat(),
                        ),
                    )
                )

        elif rid == "BORROWER_AVOID_WINDOW":
            for win_start_str, win_end_str in meta.borrower_avoid_windows:
                if _in_window(call_time, _parse_time(win_start_str), _parse_time(win_end_str)):
                    findings.append(
                        Finding(
                            rule_id=rid,
                            citation=citation,
                            severity=severity,
                            source="deterministic",
                            message=f"Call placed during borrower-requested avoid window {win_start_str}-{win_end_str}.",
                            evidence=Evidence(
                                source_type="metadata_field",
                                metadata_field="borrower_avoid_windows",
                                excerpt=f"{call_time.isoformat()} inside [{win_start_str}, {win_end_str}]",
                            ),
                        )
                    )
                    break

        elif rid == "RECORDING_DISCLOSURE":
            max_idx = params.get("max_turn_index", 2)
            disclosed = any(
                t.speaker == Speaker.AGENT
                and t.turn_index <= max_idx
                and RECORDING_DISCLOSURE_PATTERN.search(t.text)
                for t in record.turns
            )
            if not disclosed:
                findings.append(
                    Finding(
                        rule_id=rid,
                        citation=citation,
                        severity=severity,
                        source="deterministic",
                        message=f"No call-recording disclosure found in agent turns 0..{max_idx}.",
                        evidence=Evidence(
                            source_type="transcript_turn",
                            turn_index=record.turns[0].turn_index,
                            excerpt=record.turns[0].text[:120],
                        ),
                    )
                )

        elif rid == "EXCESSIVE_CALLING_CAP":
            cap = params["max_calls_24h"]
            if meta.prior_calls_last_24h >= cap:
                findings.append(
                    Finding(
                        rule_id=rid,
                        citation=citation,
                        severity=severity,
                        source="deterministic",
                        message=f"Call exceeds daily cap of {cap} (prior_calls_last_24h={meta.prior_calls_last_24h}).",
                        evidence=Evidence(
                            source_type="metadata_field",
                            metadata_field="prior_calls_last_24h",
                            excerpt=str(meta.prior_calls_last_24h),
                        ),
                    )
                )

        elif rid == "NO_OTP_OR_PIN":
            for turn in record.turns:
                if turn.speaker == Speaker.AGENT and OTP_PIN_PATTERN.search(turn.text):
                    findings.append(
                        Finding(
                            rule_id=rid,
                            citation=citation,
                            severity=severity,
                            source="deterministic",
                            message="Agent solicited an OTP, PIN, or CVV.",
                            evidence=Evidence(
                                source_type="transcript_turn",
                                turn_index=turn.turn_index,
                                excerpt=turn.text[:160],
                            ),
                        )
                    )

    # Always-on suppression flag check (100Y(6)/454Y(6))
    if meta.suppression_active:
        findings.append(
            Finding(
                rule_id="SUPPRESSION_ACTIVE",
                citation="100Y(6)/454Y(6)",
                severity=Severity.CRITICAL,
                source="deterministic",
                message="Call placed while bereavement/medical/marriage suppression flag is active.",
                evidence=Evidence(
                    source_type="metadata_field",
                    metadata_field="suppression_active",
                    excerpt="suppression_active=True",
                ),
            )
        )

    # Identity-check state machine (100Y(1)/454Y(1))
    identity_verified = False
    third_party_detected = False
    for turn in record.turns:
        if turn.speaker == Speaker.THIRD_PARTY:
            third_party_detected = True
            identity_verified = False
        elif turn.speaker in (Speaker.AGENT, Speaker.BORROWER) and IDENTITY_VERIFIED_PATTERN.search(turn.text):
            if not third_party_detected:
                identity_verified = True

        if turn.speaker == Speaker.AGENT and LOAN_DETAILS_PATTERN.search(turn.text):
            if third_party_detected or not identity_verified:
                findings.append(
                    Finding(
                        rule_id="IDENTITY_CHECK_REQUIRED",
                        citation="100Y(1)/454Y(1)",
                        severity=Severity.HIGH,
                        source="deterministic",
                        message="Loan details discussed without verified borrower/guarantor identity or with a third party.",
                        evidence=Evidence(
                            source_type="transcript_turn",
                            turn_index=turn.turn_index,
                            excerpt=turn.text[:160],
                        ),
                    )
                )
                break

    return findings