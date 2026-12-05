from __future__ import annotations

import re

from auditor.schemas import CallRecord, Evidence, Finding, Severity, Speaker

# Verhoeff checksum tables for 12-digit government ID validation
_VERHOEFF_D = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 2, 3, 4, 0, 6, 7, 8, 9, 5),
    (2, 3, 4, 0, 1, 7, 8, 9, 5, 6),
    (3, 4, 0, 1, 2, 8, 9, 5, 6, 7),
    (4, 0, 1, 2, 3, 9, 5, 6, 7, 8),
    (5, 9, 8, 7, 6, 0, 4, 3, 2, 1),
    (6, 5, 9, 8, 7, 1, 0, 4, 3, 2),
    (7, 6, 5, 9, 8, 2, 1, 0, 4, 3),
    (8, 7, 6, 5, 9, 3, 2, 1, 0, 4),
    (9, 8, 7, 6, 5, 4, 3, 2, 1, 0),
)
_VERHOEFF_P = (
    (0, 1, 2, 3, 4, 5, 6, 7, 8, 9),
    (1, 5, 7, 6, 2, 8, 3, 0, 9, 4),
    (5, 8, 0, 3, 7, 9, 6, 1, 4, 2),
    (8, 9, 1, 6, 0, 4, 3, 5, 2, 7),
    (9, 4, 5, 3, 1, 2, 6, 8, 7, 0),
    (4, 2, 8, 6, 5, 7, 3, 9, 0, 1),
    (2, 7, 9, 3, 8, 0, 6, 4, 1, 5),
    (7, 0, 4, 6, 9, 1, 3, 2, 5, 8),
)

_PAN_RE = re.compile(r"\b[A-Za-z]{3}[ABCFGHLJPTFabcfghljptf][A-Za-z][0-9]{4}[A-Za-z]\b")
_CARD_CANDIDATE_RE = re.compile(r"(?<!\d)(?:\d[ -]?){13,19}(?!\d)")
_GOV_ID_CANDIDATE_RE = re.compile(r"(?<!\d)(?:[2-9](?:[ -]?\d){11})(?!\d)")
_OTP_CVV_RE = re.compile(r"\b(otp|cvv|pin)\s*(?:is|:|-)?\s*(\d{3,6})\b", re.IGNORECASE)


def luhn_verify(digits: str) -> bool:
    if not digits.isdigit() or not (13 <= len(digits) <= 19):
        return False
    total = 0
    for idx, ch in enumerate(reversed(digits)):
        n = int(ch)
        if idx % 2 == 1:
            n *= 2
            if n > 9:
                n -= 9
        total += n
    return total % 10 == 0


def verhoeff_verify(digits: str) -> bool:
    if not digits.isdigit() or len(digits) != 12 or digits[0] in ("0", "1"):
        return False
    c = 0
    for idx, ch in enumerate(reversed(digits)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[idx % 8][int(ch)]]
    return c == 0


def redact_pii(text: str) -> str:
    """Redact unmasked PAN, Luhn-valid payment cards, Verhoeff 12-digit IDs, and context-gated OTP/CVV."""
    out = _PAN_RE.sub("[REDACTED_PAN]", text)
    out = _OTP_CVV_RE.sub(lambda m: f"{m.group(1)} [REDACTED_SECRET]", out)
    out = _CARD_CANDIDATE_RE.sub(
        lambda m: "[REDACTED_CARD]" if luhn_verify(re.sub(r"[ -]", "", m.group(0))) else m.group(0),
        out,
    )
    out = _GOV_ID_CANDIDATE_RE.sub(
        lambda m: "[REDACTED_GOV_ID]" if verhoeff_verify(re.sub(r"[ -]", "", m.group(0))) else m.group(0),
        out,
    )
    return out


def evaluate_pii(record: CallRecord) -> list[Finding]:
    """Detect unmasked PII exposure on agent turns; evidence excerpts are always redacted."""
    findings: list[Finding] = []
    for turn in record.turns:
        if turn.speaker != Speaker.AGENT:
            continue
        redacted = redact_pii(turn.text)
        if redacted != turn.text:
            findings.append(
                Finding(
                    rule_id="PII_UNMASKED_EXPOSURE",
                    citation="RBI_PRIVACY_INVARIANT",
                    severity=Severity.CRITICAL,
                    source="deterministic",
                    message="Agent turn contained unmasked sensitive PII (PAN, card, gov ID, or OTP/CVV).",
                    evidence=Evidence(
                        source_type="transcript_turn",
                        turn_index=turn.turn_index,
                        excerpt=redacted[:160],
                    ),
                )
            )
    return findings