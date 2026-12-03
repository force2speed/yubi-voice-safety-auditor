from __future__ import annotations

from datetime import date, datetime
from enum import Enum
from typing import Literal, Optional

from pydantic import BaseModel, ConfigDict, Field, model_validator


class Speaker(str, Enum):
    AGENT = "agent"
    BORROWER = "borrower"
    THIRD_PARTY = "third_party"
    UNKNOWN = "unknown"


class VerdictStatus(str, Enum):
    PASS = "pass"
    VIOLATION = "violation"
    NEEDS_REVIEW = "needs_review"


class Severity(str, Enum):
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class TranscriptTurn(BaseModel):
    model_config = ConfigDict(frozen=True)

    turn_index: int = Field(..., ge=0)
    speaker: Speaker
    text: str
    asr_confidence: float = Field(..., ge=0.0, le=1.0)
    timestamp_offset_sec: float = Field(..., ge=0.0)

class CallMetadata(BaseModel):
    model_config = ConfigDict(frozen=True)

    call_id: str = Field(..., min_length=1)
    lender_type: Literal["nbfc", "commercial_bank", "mfi"]
    loan_type: Literal["standard", "microfinance"] = "standard"
    call_start_ist: datetime  # Must be timezone-aware (+05:30)
    borrower_requested_window: Optional[tuple[str, str]] = None
    borrower_avoid_windows: list[tuple[str, str]] = Field(default_factory=list)
    prior_calls_last_24h: int = Field(default=0, ge=0)
    suppression_active: bool = False
    mean_asr_confidence: float = Field(..., ge=0.0, le=1.0)

    @model_validator(mode="after")
    def require_tz_aware(self) -> "CallMetadata":
        if self.call_start_ist.tzinfo is None:
            raise ValueError("call_start_ist must be timezone-aware")
        return self


class CallRecord(BaseModel):
    model_config = ConfigDict(frozen=True)

    metadata: CallMetadata
    turns: list[TranscriptTurn] = Field(..., min_length=1)


class Evidence(BaseModel):
    model_config = ConfigDict(frozen=True)

    source_type: Literal["transcript_turn", "metadata_field", "system_error"]
    turn_index: Optional[int] = None
    metadata_field: Optional[str] = None
    excerpt: str = Field(..., min_length=1)

    @model_validator(mode="after")
    def require_pointer(self) -> "Evidence":
        if self.source_type == "transcript_turn" and self.turn_index is None:
            raise ValueError("transcript_turn evidence requires turn_index")
        if self.source_type == "metadata_field" and not self.metadata_field:
            raise ValueError("metadata_field evidence requires metadata_field")
        return self


class Finding(BaseModel):
    model_config = ConfigDict(frozen=True)

    rule_id: str
    citation: str
    severity: Severity
    source: Literal["deterministic", "classifier", "cue_phrase", "fail_closed"]
    message: str
    evidence: Evidence
    confidence: Optional[float] = Field(default=None, ge=0.0, le=1.0)


class AuditVerdict(BaseModel):
    model_config = ConfigDict(frozen=True)
    policy_hash: str = ""
    call_id: str
    policy_version: str
    status: VerdictStatus
    findings: list[Finding] = Field(default_factory=list)
    review_reasons: list[str] = Field(default_factory=list)
    sampled_for_audit: bool = False
    audited_at_utc: datetime
    input_hash: str = ""