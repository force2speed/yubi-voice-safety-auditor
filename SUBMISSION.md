# Submission: AI Voice Agent Safety & Invariant Verification

- **Candidate Name:** Dhruv Dhoundiyal
- **Roll Number:** 23BCE1581
- **Problem Statement:** Problem 4 — AI Voice Agent Safety & Invariant Verification
- **Repository URL:** https://github.com/dhruvdhoundiyal/yubi-voice-auditor
- **Code Freeze Commit SHA:** ddb1fba413a8190e559d433589ed865a53ba1038

---

## 1. Executive Summary

This system implements an offline, deterministic compliance gate and post-call audit pipeline for automated voice debt-recovery agents under Reserve Bank of India (RBI) directions, including regulations effective 1 January 2027. It enforces policy boundaries at pre-dial (blocking non-compliant call attempts before dialing) and post-call (verifying conversational transcripts against deterministic rules and an offline calibrated semantic classifier). All verdicts are stored in a tamper-evident, hash-chained SQLite ledger with external head anchoring. The container runs with zero external network access (`--network none`) and requires no cloud LLM APIs.

---

## 2. Architecture & Compliance Invariants

The engine splits compliance evaluation by data modality across two distinct gates:
1. **Pre-Dial Gate (`pre-dial`)**: Evaluates call metadata (`call_start_ist`, `prior_calls_last_24h`, `suppression_active`, `borrower_avoid_windows`). Missing safety metadata fails closed (`BLOCK`).
2. **Post-Call Auditor (`audit` / `demo`)**: Evaluates transcripts through strict Pydantic v2 validation, an ASR confidence threshold (`mean_asr_confidence >= 0.75`), deterministic pattern and state-machine rules, and a TF-IDF + Calibrated Logistic Regression model for veiled and explicit threats.

### System Invariants Tested
- **Fail-Closed**: Schema failures, low ASR, omitted safety metadata, or runtime exceptions route to `NEEDS_REVIEW` (or `BLOCK` at pre-dial).
- **Concurrent Idempotency & Conflict Persistence**: Keyed by `(call_id, policy_version)`. Identical replays are no-ops; replays with mutated transcripts (`input_hash`) or modified policies without version bumps (`policy_hash`) raise `IdempotencyConflictError` and persist to an `audit_conflicts` table.
- **Tamper Evidence**: Cryptographic chaining (`record_hash = SHA256(prev_hash | status | payload_json)`) paired with an external `<db>.head.sha256` anchor to detect row tampering and tail truncation.

---

## 3. Regulatory Logic & Time-Travel Modeling

Rules are maintained in `policies/rbi_recovery_v1.json` (`rbi-recovery-2027.2`).
- **Microfinance Distinction**: Microfinance rules are bound to `loan_type: "microfinance"` rather than lender type, ensuring banks and NBFCs issuing microfinance facilities comply with microfinance-specific hours.
- **Time-Travel Policy Diff (`2026-12-31` to `2027-01-01`)**: Flips 5 calls to `VIOLATION` (avoid-window and mandatory recording disclosures activating in 2027) and flips 3 microfinance calls to `PASS` as calling hours expand from 09:00–18:00 to 08:00–19:00 IST.

*Regulatory Note: Rule citations (e.g., 100Z/454Z) are secondary reference keys and must be reconciled against the finalized RBI circular.*

---

## 4. Empirical Evaluation & Development Set Results

Evaluated on the curated 60-call development set (`data/sample_adversarial.json`):
- **Deterministic Recall**: 26/26 (100%).
- **Semantic Threat Recall**: 14/14 (100%, 95% one-sided Clopper-Pearson LB: 80.7%).
- **Pooled Recall**: 40/40 (100%, 95% LB: 92.8%, 0 confident misses) vs. internal naive keyword baseline of 9/40 (22.5%, 95% LB: 12.3%, 31 misses).
- **False Alarms**: 0/12 on clean calls (95% one-sided UB: 22.1%); 1 false positive on adversarial Hinglish negation (`adv-055`, scored `p = 0.85` due to n-gram overlap on threat tokens).
- **Calibration**: Brier Score `0.0786` | ECE `0.1052` (unchanged across recent commits because classifier code and `seed=42` training data were unmodified).

---

## 5. 10× Scaling Bottleneck Analysis

A 10× volume surge from 10–15 calls/sec requires sustained processing of 100–150 calls/sec.
- **Measured Bottleneck**: Single-writer SQLite WAL with `synchronous=FULL` forces per-transaction `fsync` calls. On the 1,200-request 8-worker burst benchmark, Docker (`--network none`) measures **93.3 calls/sec** (`p50 = 41.27 ms`, `p99 = 775.91 ms`) and Host measures **131.7 calls/sec** (`p50 = 20.34 ms`, `p99 = 1319.32 ms`), with `0` chaos calls slipping as `PASS`. The system is not low-latency under concurrent load.
- **Proposed Remediation**: In-process micro-batching (queueing commits to a single writer while checking intra-batch conflicts before commit) to amortize `fsync` overhead (unmeasured), followed by migration to PostgreSQL 16 with serialized chain appends (`ON CONFLICT (call_id, policy_version) DO UPDATE SET call_id = EXCLUDED.call_id RETURNING ...` to verify stored hashes).

---

## 6. User Interface & Operator Workflows

- **CLI Interface**: Supports `demo`, `audit <file.jsonl>`, `pre-dial <file.jsonl>`, `validate-policy <policy.json>`, and `explain <call_id>` (prints verdict, policy version, input hash, ledger hash, and cited evidence).
- **HTML Audit Report**: Standalone `output/report.html` with interactive transcript filtering, calibration curves, and ledger verification status.

---

## 7. AI Audit Log

- **Flaw Detected**: An early AI-generated policy draft tied microfinance calling-hour exemptions to `lender_type == "mfi"`, subjecting bank- and NBFC-issued microfinance loans to standard 08:00–19:00 hours pre-2027.
- **Fix**: Added `loan_type` to `CallMetadata`, split microfinance rules into pre-2027 (`09:00–18:00`) and post-2027 (`08:00–19:00`) policies, and tested the transition in `test_replay_diff.py`.

---

## 8. Verification & Run Commands

```bash
# Measured no-cache build + offline run: 2m42s (144.2s build + 18.0s run, under 3-min limit)
docker build --no-cache -t yubi-voice-auditor .
docker run --rm --network none -v "$(pwd)/output:/app/output" yubi-voice-auditor

# Run all 27 unit, property, invariant, and edge-case tests
pytest -q