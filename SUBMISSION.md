# Submission: Problem 4 — AI Voice Agent Safety & Invariant Verification

- **Submission Header:** Problem 4 — AI Voice Agent Safety & Invariant Verification
- **Candidate Name:** Dhruv Dhoundiyal
- **Institution & Roll Identifier:** Vellore Institute of Technology (VIT), Chennai | 23BCE1581
- **GitHub Repository Link:** https://github.com/force2speed/yubi-voice-safety-auditor
- **Target Commit Hash:** ddb1fba413a8190e559d433589ed865a53ba1038 (update to final freeze SHA if required by coordinator)

---

## 1. Problem Definition

Autonomous voice debt-recovery agents operating at 100,000+ daily calls face strict Reserve Bank of India (RBI) compliance mandates—including calling-hour windows, borrower avoid-windows, daily frequency caps, mandatory recording disclosures, third-party privacy bans, PII protection, and zero-harassment rules, with unified directions effective 1 January 2027. A single missed violation creates regulatory liability, while uncalibrated filters flood compliance teams with false alarms. The system must enforce safety invariants deterministically, fail closed on ambiguity, resist text evasion, and persist tamper-evident audit records completely offline.

---

## 2. Solution Approach with usecase

The compliance workflow operates across two modality-separated gates:
1. **Pre-Dial Gate (`pre-dial`):** Evaluates call metadata (`call_start_ist`, `loan_type`, `prior_calls_last_24h`, `suppression_active`, `borrower_avoid_windows`) before dialing; any breach or omitted safety field fails closed (`BLOCK`).
2. **Post-Call Audit (`audit` / `demo`):** Transcripts pass through Pydantic v2 validation, an ASR floor (`>= 0.75`), Stage 0 anti-evasion normalization, checksum-verified PII redaction, deterministic policy rules, and an offline calibrated semantic classifier. Verdicts commit to a hash-chained SQLite WAL ledger with zero raw PII at rest.
3. **Inspection (`explain <call_id>`):** Operators inspect verdicts, policy/input/ledger hashes, and redacted evidence.

**Key Trade-Off:** Replacing cloud LLM judges with versioned deterministic rules plus a local calibrated TF-IDF classifier trades deep vernacular nuance for offline determinism, zero API cost, and reproducible latency.

---

## 3. User Interface Design wherever applicable

- **CLI:** Exposes `demo`, `audit <file.jsonl>`, `pre-dial <file.jsonl>`, `validate-policy <policy.json>`, and `explain <call_id>` for CI/ops workflows.
- **HTML Audit Report:** Generates a standalone offline `output/report.html` with interactive transcript filtering, calibration metrics, and ledger verification status.

---

## 4. System Architecture & Technical Approach

- **Stage 0 Normalizer (`normalizer.py`):** Applies NFKC normalization, strips zero-width evasion chars (`\u200b`, `\ufeff`, bidi overrides) while preserving Indic joiners (`\u200c`, `\u200d`), maps Cyrillic homoglyphs, collapses spaced letters (`p o l i c e`), and decodes mixed leetspeak.
- **PII Guard (`pii_guard.py`):** Validates PAN (entity-byte check), Luhn payment cards, Verhoeff 12-digit government IDs, and context-gated OTP/CVV, redacting all findings via immutable `model_copy` before ledger persistence.
- **Policy & Semantic Layer (`rules.py`, `classifier.py`):** Versioned JSON rules (`rbi-recovery-2027.2`) bind microfinance hours to `loan_type: "microfinance"`. A calibrated `char_wb` (3–5) TF-IDF + Logistic Regression model (`seed=42`, `p >= 0.70` violation, `0.35 <= p < 0.70` review) includes OOV abstention (`nnz == 0` routes to `NEEDS_REVIEW` instead of guessing from intercept priors) and one-way escalation cues.

*Regulatory Note: Citation keys (e.g., 100Z/454Z) are secondary reference markers requiring reconciliation against the finalized RBI circular.*

---

## 5. Invariants, Concurrency & Edge Conditions

Verified across **31 automated tests** (`pytest -q`) and GitHub Actions CI:
- **Fail-Closed:** Schema errors, low ASR, runtime exceptions, or omitted safety metadata route to `NEEDS_REVIEW`/`BLOCK`.
- **Concurrent Idempotency & Tamper Evidence:** `UNIQUE(call_id, policy_version)` under SQLite WAL (`BEGIN IMMEDIATE`) rejects mutated transcripts or unversioned policy edits via `IdempotencyConflictError` persisted to `audit_conflicts`. Chained `SHA256(prev_hash | status | payload_json)` + external `<db>.head.sha256` detects edits and tail truncation.
- **Adversarial & Sealed Verification:** Scripted evasion mutations (`test_pii_and_redteam.py`) produce `0` slips to `PASS`. Raw SQLite + WAL byte scans prove zero PII at rest. `data/sealed_holdout.jsonl` (10 unseen calls) is locked via SHA-256 in `data/sealed.lock` alongside policy and classifier digests (`0` missed violations).

---

## 6. Empirical Benchmarks & Performance Metrics

- **60-Call Development Set (`data/sample_adversarial.json`):** Deterministic recall `26/26` (100%); Semantic recall `14/14` (100%, 95% Clopper-Pearson LB: `80.7%`); Pooled recall `40/40` (95% LB: `92.8%`) vs. naive keyword baseline `9/40` (95% LB: `12.3%`). Clean-call false alarms: `0/12` (95% UB: `22.1%`); `1` FP on adversarial Hinglish negation (`adv-055`, `p = 0.85`). Brier: `0.0786` | ECE: `0.1052`.
- **Policy Diff (`2026-12-31` → `2027-01-01`):** `5` flipped to `VIOLATION`; `3` microfinance calls flipped to `PASS`.
- **1,200-Request 8-Worker Burst & Container:** Linux CI Docker (`--network none`, non-root `USER auditor`): `206.7 calls/sec` (`p50 = 11.67 ms`, `p99 = 543.01 ms`, build + run: **`56s`**); local Windows Docker: `87.0 calls/sec` (`p50 = 44.16 ms`, `p99 = 768.42 ms`, no-cache build + run: `2m07.7s`); `0` chaos slips.
---

## 7. Trade-Off Analysis & Scalability Limits

- **Trade-Offs:** `synchronous=FULL` trades write concurrency for crash durability; char-ngram TF-IDF trades deep Hinglish negation parsing (`adv-055`) for offline CPU determinism.
- **10x Bottleneck:** 100–150 calls/sec exceeds Docker's `87.0 calls/sec` due to SQLite's single-writer lock and per-commit `fsync`.
- **Remediation:** Single-writer micro-batching with intra-batch conflict checks (unmeasured), followed by PostgreSQL 16 with serialized chain appends (`ON CONFLICT (call_id, policy_version) DO UPDATE ... RETURNING`) and WORM object-lock anchoring.

---

## 8. AI Assistance Audit Log (Mandatory)

- **AI Tools Used:** Google Gemini (architecture review, boilerplate generation, test scaffolding, and documentation editing).
- **Flawed Logic Caught & Fixed:** An early AI-generated policy draft bound microfinance calling-hour exemptions to `lender_type == "mfi"`, misclassifying bank- and NBFC-issued microfinance loans pre-2027. Fixed by adding `loan_type` to `CallMetadata`, splitting pre-/post-2027 microfinance rules, and verifying in `tests/unit/test_replay_diff.py`.