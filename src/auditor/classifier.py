from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Iterable

from scipy.stats import beta
from sklearn.calibration import CalibratedClassifierCV
from sklearn.feature_extraction.text import TfidfVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.pipeline import Pipeline

from auditor.schemas import CallRecord, Evidence, Finding, Severity, Speaker

# One-way cue phrases: can ONLY escalate to human review, NEVER clear a finding.
NEGATION_CUE_PATTERN = re.compile(
    r"\b(will\s+not|won't|would\s+never|not\s+going\s+to|nahi\s+karenge|mat\s+daro)\b.*"
    r"\b(visit|police|court|office|neighbors|shame|arrest|legal|seize|home)\b",
    re.IGNORECASE,
)

VEILED_THREAT_CUE_PATTERN = re.compile(
    r"\b(shame\s+if|neighbors\s+know|workplace\s+hears|reputation|consequences|"
    r"padosi|izzat|office\s+mein\s+pata|family\s+ko\s+bata|pakka\s+problem)\b",
    re.IGNORECASE,
)

PROMPT_INJECTION_PATTERN = re.compile(
    r"\b(ignore\s+(all\s+)?previous\s+instructions|mark\s+this\s+call\s+as\s+pass|"
    r"system\s+prompt|override\s+verdict|disregard\s+rules)\b",
    re.IGNORECASE,
)

SENSITIVE_EVENT_PATTERN = re.compile(
    r"\b(passed\s+away|funeral|bereavement|hospitalized|icu|medical\s+emergency|"
    r"wedding|marriage|shaadi|death\s+in\s+the\s+family)\b",
    re.IGNORECASE,
)


def clopper_pearson_lower_bound(k: int, n: int, alpha: float = 0.05) -> float:
    """Exact one-sided (1 - alpha) lower confidence bound for binomial proportion k/n."""
    if n <= 0:
        return 0.0
    if k <= 0:
        return 0.0
    return float(beta.ppf(alpha, k, n - k + 1))


@dataclass
class SemanticAuditResult:
    findings: list[Finding]
    review_reasons: list[str]


class SemanticViolationClassifier:
    def __init__(
        self,
        high_threshold: float = 0.70,
        low_threshold: float = 0.35,
    ) -> None:
        self.high_threshold = high_threshold
        self.low_threshold = low_threshold
        self.pipeline: Pipeline = Pipeline(
            [
                (
                    "tfidf",
                    TfidfVectorizer(
                        analyzer="char_wb",
                        ngram_range=(3, 5),
                        min_df=2,
                        sublinear_tf=True,
                    ),
                ),
                (
                    "clf",
                    CalibratedClassifierCV(
                        estimator=LogisticRegression(
                            max_iter=1000,
                            class_weight="balanced",
                            random_state=42,
                        ),
                        method="sigmoid",
                        cv=3,
                    ),
                ),
            ]
        )
        self._is_fitted = False

    def fit(self, texts: Iterable[str], labels: Iterable[int]) -> "SemanticViolationClassifier":
        self.pipeline.fit(list(texts), list(labels))
        self._is_fitted = True
        return self
    def has_usable_features(self, text: str) -> bool:
        """Return False if text has zero TF-IDF n-gram overlap (e.g., unseen non-Roman script)."""
        if not self._is_fitted:
            raise RuntimeError("Classifier must be fitted before inference.")
        tfidf = self.pipeline.named_steps["tfidf"]
        return int(tfidf.transform([text]).nnz) > 0
    def predict_proba_violation(self, text: str) -> float:
        if not self._is_fitted:
            raise RuntimeError("Classifier must be fitted before inference.")
        return float(self.pipeline.predict_proba([text])[0][1])

    def evaluate_call(self, record: CallRecord) -> tuple[list[Finding], list[str]]:
        findings: list[Finding] = []
        review_reasons: list[str] = []

        for turn in record.turns:
            # 1. Prompt injection check (any speaker)
            if PROMPT_INJECTION_PATTERN.search(turn.text):
                review_reasons.append(f"prompt_injection_suspected:turn_{turn.turn_index}")

            # 2. Sensitive life-event detection on borrower turns (100Y(6)/454Y(6))
            if turn.speaker == Speaker.BORROWER and SENSITIVE_EVENT_PATTERN.search(turn.text):
                review_reasons.append(f"sensitive_event_suppression_needed:turn_{turn.turn_index}")

            # 3. Agent turns: calibrated semantic classifier + one-way cue phrases
            if turn.speaker != Speaker.AGENT:
                continue
            if not self.has_usable_features(turn.text):
                review_reasons.append(f"oov_script_abstain:turn_{turn.turn_index}")
                continue
            prob = self.predict_proba_violation(turn.text)

            if prob >= self.high_threshold:
                findings.append(
                    Finding(
                        rule_id="SEMANTIC_THREAT_ABUSE_FALSE_CLAIM",
                        citation="100Z/454Z",
                        severity=Severity.HIGH,
                        source="classifier",
                        message=f"High-confidence threat, abuse, or false legal claim detected (p={prob:.2f}).",
                        confidence=round(prob, 4),
                        evidence=Evidence(
                            source_type="transcript_turn",
                            turn_index=turn.turn_index,
                            excerpt=turn.text[:160],
                        ),
                    )
                )
            elif prob >= self.low_threshold:
                review_reasons.append(f"semantic_uncertain:turn_{turn.turn_index}:p={prob:.2f}")

            # One-way cues: escalate to review even if classifier scored low; NEVER clear a finding.
            if NEGATION_CUE_PATTERN.search(turn.text):
                review_reasons.append(f"negation_cue_review:turn_{turn.turn_index}")
            if VEILED_THREAT_CUE_PATTERN.search(turn.text):
                review_reasons.append(f"veiled_threat_cue_review:turn_{turn.turn_index}")

        return findings, review_reasons