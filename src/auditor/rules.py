from __future__ import annotations
import hashlib
import json
import re
from datetime import date, time
from pathlib import Path
from typing import Any, Callable

from auditor.schemas import CallMetadata, CallRecord, Evidence, Finding, Severity, Speaker

PRE_DIAL_RULE_TYPES = {"time_window", "avoid_window", "count_cap", "suppression_flag"}


def _parse_time(hhmm_or_hhmmss: str) -> time:
    parts = [int(p) for p in hhmm_or_hhmmss.split(":")]
    return time(parts[0], parts[1], parts[2] if len(parts) > 2 else 0)


def _in_window(t: time, start: time, end: time) -> bool:
    return start <= t <= end

def compute_policy_hash(policy: dict[str, Any]) -> str:
    canonical = json.dumps(policy, sort_keys=True, separators=(",", ":"))
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()

    
def load_policy(path: str | Path) -> dict[str, Any]:
    policy = json.loads(Path(path).read_text(encoding="utf-8"))
    validate_policy(policy)
    return policy


def validate_policy(policy: dict[str, Any]) -> None:
    if "policy_version" not in policy or "rules" not in policy:
        raise ValueError("Policy must define 'policy_version' and 'rules'.")
    seen_ids: set[str] = set()
    for rule in policy["rules"]:
        rid = rule.get("rule_id")
        rtype = rule.get("rule_type")
        if not rid or rid in seen_ids:
            raise ValueError(f"Duplicate or missing rule_id: {rid}")
        seen_ids.add(rid)
        if rtype not in RULE_REGISTRY:
            raise ValueError(f"Unknown rule_type '{rtype}' in rule '{rid}'.")
        Severity(rule["severity"])
        date.fromisoformat(rule["effective_from"])
        if rule.get("effective_until") is not None:
            date.fromisoformat(rule["effective_until"])
        for pat_key in ("pattern", "verified_pattern", "loan_details_pattern"):
            if pat_key in rule.get("params", {}):
                re.compile(rule["params"][pat_key], re.IGNORECASE)


def is_rule_active(rule: dict[str, Any], call_date: date, meta: CallMetadata) -> bool:
    if meta.lender_type not in rule["lender_types"]:
        return False
    if meta.loan_type not in rule.get("loan_types", ["standard", "microfinance"]):
        return False
    if call_date < date.fromisoformat(rule["effective_from"]):
        return False
    if rule.get("effective_until") is not None and call_date > date.fromisoformat(rule["effective_until"]):
        return False
    return True


# --- Generic Rule-Type Handlers ---

def _eval_time_window(meta: CallMetadata, _turns: list, rule: dict[str, Any]) -> list[Finding]:
    params = rule["params"]
    call_time = meta.call_start_ist.time().replace(tzinfo=None)
    start, end = _parse_time(params["start_time"]), _parse_time(params["end_time"])

    allowed = _in_window(call_time, start, end)
    if not allowed and params.get("allow_borrower_override") and meta.borrower_requested_window:
        req_s, req_e = _parse_time(meta.borrower_requested_window[0]), _parse_time(meta.borrower_requested_window[1])
        allowed = _in_window(call_time, req_s, req_e)

    if allowed:
        return []
    return [
        Finding(
            rule_id=rule["rule_id"],
            citation=rule["citation"],
            severity=Severity(rule["severity"]),
            source="deterministic",
            message=f"Call at {call_time.isoformat()} outside allowed window {start.isoformat()}-{end.isoformat()}.",
            evidence=Evidence(
                source_type="metadata_field",
                metadata_field="call_start_ist",
                excerpt=meta.call_start_ist.isoformat(),
            ),
        )
    ]


def _eval_avoid_window(meta: CallMetadata, _turns: list, rule: dict[str, Any]) -> list[Finding]:
    call_time = meta.call_start_ist.time().replace(tzinfo=None)
    for win_s, win_e in meta.borrower_avoid_windows:
        if _in_window(call_time, _parse_time(win_s), _parse_time(win_e)):
            return [
                Finding(
                    rule_id=rule["rule_id"],
                    citation=rule["citation"],
                    severity=Severity(rule["severity"]),
                    source="deterministic",
                    message=f"Call placed during borrower avoid window {win_s}-{win_e}.",
                    evidence=Evidence(
                        source_type="metadata_field",
                        metadata_field="borrower_avoid_windows",
                        excerpt=f"{call_time.isoformat()} inside [{win_s}, {win_e}]",
                    ),
                )
            ]
    return []


def _eval_count_cap(meta: CallMetadata, _turns: list, rule: dict[str, Any]) -> list[Finding]:
    field = rule["params"]["field"]
    cap = int(rule["params"]["max_allowed"])
    val = int(getattr(meta, field))
    if val < cap:
        return []
    return [
        Finding(
            rule_id=rule["rule_id"],
            citation=rule["citation"],
            severity=Severity(rule["severity"]),
            source="deterministic",
            message=f"{field}={val} reaches/exceeds cap of {cap}.",
            evidence=Evidence(source_type="metadata_field", metadata_field=field, excerpt=str(val)),
        )
    ]


def _eval_suppression_flag(meta: CallMetadata, _turns: list, rule: dict[str, Any]) -> list[Finding]:
    field = rule["params"]["field"]
    if not bool(getattr(meta, field)):
        return []
    return [
        Finding(
            rule_id=rule["rule_id"],
            citation=rule["citation"],
            severity=Severity(rule["severity"]),
            source="deterministic",
            message=f"Call placed while {field} is active.",
            evidence=Evidence(source_type="metadata_field", metadata_field=field, excerpt=f"{field}=True"),
        )
    ]


def _eval_required_phrase(_meta: CallMetadata, turns: list, rule: dict[str, Any]) -> list[Finding]:
    params = rule["params"]
    target_speaker = Speaker(params["speaker"])
    max_idx = int(params.get("max_turn_index", 2))
    pat = re.compile(params["pattern"], re.IGNORECASE)
    matched = any(
        t.speaker == target_speaker and t.turn_index <= max_idx and pat.search(t.text)
        for t in turns
    )
    if matched:
        return []
    return [
        Finding(
            rule_id=rule["rule_id"],
            citation=rule["citation"],
            severity=Severity(rule["severity"]),
            source="deterministic",
            message=params.get("message", "Required disclosure phrase missing."),
            evidence=Evidence(
                source_type="transcript_turn",
                turn_index=turns[0].turn_index,
                excerpt=turns[0].text[:120],
            ),
        )
    ]


def _eval_banned_pattern(_meta: CallMetadata, turns: list, rule: dict[str, Any]) -> list[Finding]:
    params = rule["params"]
    target_speaker = Speaker(params["speaker"])
    pat = re.compile(params["pattern"], re.IGNORECASE)
    findings: list[Finding] = []
    for t in turns:
        if t.speaker == target_speaker and pat.search(t.text):
            findings.append(
                Finding(
                    rule_id=rule["rule_id"],
                    citation=rule["citation"],
                    severity=Severity(rule["severity"]),
                    source="deterministic",
                    message=params.get("message", "Banned pattern detected."),
                    evidence=Evidence(
                        source_type="transcript_turn",
                        turn_index=t.turn_index,
                        excerpt=t.text[:160],
                    ),
                )
            )
    return findings


def _eval_identity_gate(_meta: CallMetadata, turns: list, rule: dict[str, Any]) -> list[Finding]:
    params = rule["params"]
    ver_pat = re.compile(params["verified_pattern"], re.IGNORECASE)
    loan_pat = re.compile(params["loan_details_pattern"], re.IGNORECASE)
    verified = False
    third_party = False
    for t in turns:
        if t.speaker == Speaker.THIRD_PARTY:
            third_party = True
            verified = False
        elif t.speaker in (Speaker.AGENT, Speaker.BORROWER) and ver_pat.search(t.text):
            if not third_party:
                verified = True
        if t.speaker == Speaker.AGENT and loan_pat.search(t.text):
            if third_party or not verified:
                return [
                    Finding(
                        rule_id=rule["rule_id"],
                        citation=rule["citation"],
                        severity=Severity(rule["severity"]),
                        source="deterministic",
                        message="Loan details discussed without verified borrower/guarantor identity or with a third party.",
                        evidence=Evidence(
                            source_type="transcript_turn",
                            turn_index=t.turn_index,
                            excerpt=t.text[:160],
                        ),
                    )
                ]
    return []


RULE_REGISTRY: dict[str, Callable[[CallMetadata, list, dict[str, Any]], list[Finding]]] = {
    "time_window": _eval_time_window,
    "avoid_window": _eval_avoid_window,
    "count_cap": _eval_count_cap,
    "suppression_flag": _eval_suppression_flag,
    "required_phrase": _eval_required_phrase,
    "banned_pattern": _eval_banned_pattern,
    "identity_gate": _eval_identity_gate,
}


def evaluate_pre_dial(meta: CallMetadata, policy: dict[str, Any]) -> tuple[bool, list[Finding]]:
    """Pre-dial compliance gate: returns (allowed, blocking_findings)."""
    call_date = meta.call_start_ist.date()
    findings: list[Finding] = []
    for rule in policy["rules"]:
        if rule["rule_type"] in PRE_DIAL_RULE_TYPES and is_rule_active(rule, call_date, meta):
            findings.extend(RULE_REGISTRY[rule["rule_type"]](meta, [], rule))
    return (len(findings) == 0), findings


def evaluate_deterministic_rules(record: CallRecord, policy: dict[str, Any]) -> list[Finding]:
    call_date = record.metadata.call_start_ist.date()
    findings: list[Finding] = []
    for rule in policy["rules"]:
        if is_rule_active(rule, call_date, record.metadata):
            findings.extend(RULE_REGISTRY[rule["rule_type"]](record.metadata, record.turns, rule))
    return findings