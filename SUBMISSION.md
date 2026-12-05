# Submission: Problem 4 — AI Voice Agent Safety & Invariant Verification

- **Submission Header:** Problem 4 — AI Voice Agent Safety & Invariant Verification
- **Candidate Name:** Dhruv Dhoundiyal
- **Institution & Roll Identifier:** Vellore Institute of Technology (VIT), Chennai | 23BCE1581
- **GitHub Repository Link:** https://github.com/force2speed/yubi-voice-safety-auditor
- **Target Commit Hash:** ddb1fba413a8190e559d433589ed865a53ba1038 (code-freeze SHA)

---

## 1. Problem Definition

Autonomous voice debt-recovery agents operating at 100,000+ daily calls face strict Reserve Bank of India (RBI) compliance mandates—including calling-hour windows, borrower avoid-windows, daily frequency caps, mandatory recording disclosures, third-party privacy bans, and zero-harassment rules, with unified directions taking effect on 1 January 2027. A single missed violation creates regulatory liability, while uncalibrated keyword filters flood compliance teams with false alarms. The system must continuously verify safety invariants deterministically, fail closed on ambiguity, and produce tamper-evident audit records without relying on external network APIs.

---

## 2. Solution Approach with usecase

From a compliance operator's perspective, the workflow runs in two modality-separated stages:
1. **Pre-Dial Gate (`pre-dial`):** Before a dialer connects, metadata (`call_start_ist`, `loan_type`, `prior_calls_last_24h`, `suppression_active`, `borrower_avoid_windows`) is checked. Any rule breach or omitted safety field fails closed (`BLOCK`).
2. **Post-Call Audit (`audit` / `demo`):** Completed transcripts pass through Pydantic v2 schema validation, an ASR confidence floor (`>= 0.75`), deterministic policy rules, and an offline calibrated semantic classifier. Verdicts (`PASS`, `VIOLATION`, `NEEDS_REVIEW`) are committed to a hash-chained SQLite ledger.
3. **Inspection (`explain <call_id>`):** Operators query any call to view its verdict, policy version, input hash, ledger hash, and cited transcript/metadata evidence.

**Key Trade-Off:** Replacing cloud LLM judges with versioned deterministic rules plus a local TF-IDF + Calibrated Logistic Regression classifier trades nuanced vernacular comprehension for offline determinism, zero API cost, and reproducible latency.

---

## 3. User Interface Design wherever applicable

- **CLI:** Exposes `demo`, `audit <file.jsonl>`, `pre-dial <file.jsonl>`, `validate-policy <policy.json>`, and `explain <call_id>` for headless CI/ops integration.
- **HTML Audit Report:** Generates a standalone, offline `output/report.html` featuring verdict summaries, interactive transcript filtering, calibration metrics, and ledger verification status.

---

## 4. System Architecture & Technical Approach

Policies are stored as versioned JSON (`policies/rbi_recovery_v1.json`, `rbi-recovery-2027.2`) and dispatched via a rule-type registry (`time_window`, `avoid_window`, `count_cap`, `suppression_flag`, `required_phrase`, `banned_pattern`, `identity_gate`). Microfinance rules bind to `loan_type: "microfinance"` rather than lender type so bank- and NBFC-issued microfinance loans follow microfinance hours.

For unstructured harassment and veiled threats, sub-word character (2–5) and word (1–2) TF-IDF features feed a `CalibratedClassifierCV(LogisticRegression, method="sigmoid")` model trained offline (`seed=42`). Provisional thresholds route `p >= 0.70` to `VIOLATION` and `0.35 <= p < 0.70` to `NEEDS_REVIEW`. One-way escalation cues (veiled threats, negation, prompt injection) can only promote `PASS` to `NEEDS_REVIEW`, never downgrade a `VIOLATION`.

*Regulatory Note: Citation keys (e.g., 100Z/454Z) are unconfirmed secondary reference markers and must be reconciled against the finalized RBI circular.*

---

## 5. Invariants, Concurrency & Edge Conditions

All 7 invariants are tested across **27 automated tests** (`pytest -q`):
- **Fail-Closed:** Malformed JSON, low ASR (`< 0.75`), runtime exceptions, or omitted safety fields (`prior_calls_last_24h`, `suppression_active`, `borrower_avoid_windows`) route to `NEEDS_REVIEW`/`BLOCK`. Explicit `[]` passes; omission fails closed.
- **Concurrent Idempotency & Conflict Persistence:** Keyed by `UNIQUE(call_id, policy_version)` under SQLite WAL (`BEGIN IMMEDIATE`). Identical replays are no-ops; mutated transcripts (`input_hash`) or unversioned policy edits (`policy_hash`) raise `IdempotencyConflictError`, persist to `audit_conflicts`, and route to `NEEDS_REVIEW`.
- **Tamper Evidence:** Chained `record_hash = SHA256(prev_hash | status | payload_json)` with an external `<db>.head.sha256` anchor catches row edits and tail truncation.
- **Edge Cases Tested:** Calling-hour boundary seconds (`07:59:59` vs `08:00:00`), overload priority preservation (`ReviewQueue` never drops high/critical items), time-travel policy diffs (`2026-12-31` to `2027-01-01`), and adversarial prompt injections.

---

## 6. Empirical Benchmarks & Performance Metrics

Evaluated on the curated 60-call development set (`data/sample_adversarial.json`) and a 1,200-request 8-worker burst benchmark (1,000 unique + 200 duplicate replays + 41 chaos records):
- **Development Set Recall:** Deterministic `26/26` (100%); Semantic `14/14` (100%, 95% Clopper-Pearson LB: `80.7%`); Pooled `40/40` (95% LB: `92.8%`, `0` confident misses) vs. internal naive keyword baseline `9/40` (95% LB: `12.3%`, `31` misses).
- **False Alarms & Calibration:** `0/12` on clean calls (95% UB: `22.1%`); `1` false positive on adversarial Hinglish negation (`adv-055`, `p = 0.85`). Brier: `0.0786` | ECE: `0.1052`.
- **Policy Diff (`2026-12-31` -> `2027-01-01`):** `5` flipped to `VIOLATION`; `3` microfinance calls flipped to `PASS`.
- **Burst Throughput & Build:** Docker (`--network none`): `87.0 calls/sec` (`p50 = 44.16 ms`, `p99 = 768.42 ms`); Host (Windows, Python 3.12): `131.7 calls/sec` (`p50 = 20.34 ms`, `p99 = 1319.32 ms`); `0` chaos calls slipped as `PASS`. Full no-cache Docker build + run: **`2m07.7s`**.

---

## 7. Trade-Off Analysis & Scalability Limits

- **Trade-Offs:** Strict `synchronous=FULL` durability sacrifices write concurrency for crash safety; bag-of-words TF-IDF sacrifices deep vernacular syntax understanding (`adv-055`) for sub-millisecond offline CPU inference.
- **10x Bottleneck:** 10x of a 10–15 calls/sec baseline is 100–150 calls/sec, exceeding Docker's `87.0 calls/sec`. The bottleneck is SQLite's single-writer lock with per-commit `fsync`, driving `p99` near 1 second (not low-latency under concurrent load).
- **Proposed Remediation:** Micro-batching commits via a single writer queue with intra-batch conflict checks (unmeasured), followed by migration to PostgreSQL 16 with serialized appends (`ON CONFLICT (call_id, policy_version) DO UPDATE SET call_id = EXCLUDED.call_id RETURNING ...` to inspect stored hashes) and WORM object-lock anchoring.

---

## 8. AI Assistance Audit Log (Mandatory)

- **AI Tools Used:** Google Gemini (architecture review, boilerplate generation, test scaffolding, and documentation editing).
- **Flawed Logic Caught & Fixed:** An early AI-generated policy draft bound microfinance calling-hour exemptions to `lender_type == "mfi"`, causing bank- and NBFC-issued microfinance loans to be evaluated under standard 08:00–19:00 hours pre-2027 instead of 09:00–18:00. Diagnosed by cross-checking RBI microfinance asset-class applicability, fixed by adding `loan_type` to `CallMetadata` and splitting pre-/post-2027 microfinance rules, and tested in `tests/unit/test_replay_diff.py`.