from __future__ import annotations

import hashlib
import json
from pathlib import Path

from auditor.classifier import SemanticViolationClassifier
from auditor.router import audit_call
from auditor.rules import load_policy
from auditor.schemas import VerdictStatus


def test_sealed_holdout_lock_integrity_and_evaluation() -> None:
    lock = json.loads(Path("data/sealed.lock").read_text(encoding="utf-8"))
    for rel_path, expected_sha in lock.items():
        normalized_bytes = Path(rel_path).read_bytes().replace(b"\r\n", b"\n")
        actual_sha = hashlib.sha256(normalized_bytes).hexdigest()
        assert actual_sha == expected_sha, f"Sealed artifact modified: {rel_path}"

    policy = load_policy("policies/rbi_recovery_v1.json")
    clf = SemanticViolationClassifier().fit(
        [
            "We will send police to your home today if you do not pay.",
            "Police will arrest you at your office tomorrow.",
            "We will shame you in front of your neighbors and family.",
            "Pay immediately or face arrest and legal seizure.",
            "Hello, this is a polite reminder about your upcoming EMI.",
            "Please let us know a convenient time to discuss your account.",
            "Thank you for confirming your identity, how can I help today?",
            "Your payment due date is next Monday, thank you for your time.",
        ],
        [1, 1, 1, 1, 0, 0, 0, 0],
    )

    rows = [
        json.loads(line)
        for line in Path("data/sealed_holdout.jsonl").read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    missed_violations = 0
    for row in rows:
        verdict = audit_call(row["record"], policy, semantic_fn=clf.evaluate_call)
        if row["expected"] == "violation" and verdict.status == VerdictStatus.PASS:
            missed_violations += 1

    # Core safety invariant: zero violating calls in the sealed set may slip through as PASS
    assert missed_violations == 0