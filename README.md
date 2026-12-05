# Yubi Engineering Campus Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

Offline-first, fail-closed compliance auditor for AI loan-recovery voice calls, aligned with Reserve Bank of India (RBI) recovery directions effective **1 January 2027** (including per-rule effective dates for pre-2027 microfinance rules).

## Architecture Flow

- **Pre-Dial Gate (`pre-dial`):** `Call Metadata (JSON)` → `Safety Field Presence & Rule Gate (Fail-Closed)` → `ALLOW / BLOCK`
- **Post-Call Auditor (`audit` / `demo`):** `Call Record (JSON)` → `Schema & ASR Confidence Gate (Fail-Closed)` → `Stage 0 Anti-Evasion Normalizer` → `Checksum/Context PII Guard & Redactor` → `Versioned Deterministic Rule Engine` → `Calibrated Char n-gram TF-IDF (with OOV Abstention) + One-Way Escalation Cues` → `Priority-Protected Review Queue` → `SQLite WAL Hash-Chained Ledger` → `Static HTML Report`

## One-Command Execution (Under 3 Minutes)

```bash
make run
```

Or run directly via non-root, network-disabled Docker (clean-room Linux CI build + offline run: **56s**; local Windows no-cache: **2m07.7s**):

```bash
docker build --no-cache -t yubi-voice-auditor . && docker run --rm --network none -v "$(pwd)/output:/app/output" yubi-voice-auditor
```

## Invariant Verification Matrix (31 Automated Tests)

| ID | System Invariant | Automated Verification |
|---|---|---|
| **I1** | Fail-closed on schema errors, low ASR (`< 0.75`), omitted safety metadata, or runtime exceptions | `tests/invariant/test_invariants.py` |
| **I2** | Concurrent idempotency & conflict persistence (`UNIQUE(call_id, policy_version)` + `audit_conflicts`) | `tests/invariant/test_invariants.py`, `tests/unit/test_panel_edge_cases.py` |
| **I3** | Tamper-evident SHA-256 hash chain + external `<db>.head.sha256` truncation anchor | `tests/invariant/test_invariants.py` |
| **I4** | Every `VIOLATION` cites grounded transcript or metadata evidence | `tests/invariant/test_invariants.py` |
| **I5** | Zero raw PII at rest in SQLite DB and WAL files (`PAN`, Luhn card, Verhoeff 12-digit ID, OTP/CVV) | `tests/unit/test_pii_and_redteam.py::test_pii_redaction_and_zero_raw_pii_at_rest` |
| **I6** | Anti-evasion invariance: zero-width, Cyrillic homoglyphs, spaced letters, leetspeak, and prompt injections never slip to `PASS` | `tests/unit/test_pii_and_redteam.py::test_redteam_mutations_never_slip_to_pass` |
| **I7** | Time-travel regulatory replay (`2026-12-31` → `2027-01-01` microfinance & avoid-window transitions) | `tests/unit/test_replay_diff.py::test_policy_diff_pre_vs_post_2027` |
| **I8** | Sealed holdout integrity: SHA-256 lock (`data/sealed.lock`) over holdout data, policy, and classifier | `tests/unit/test_sealed_lock.py::test_sealed_holdout_lock_integrity_and_evaluation` |

## Testing & CLI Commands

```bash
# Run all 31 unit, property, invariant, red-team, and sealed-lock tests
pytest -q

# Inspect a specific call verdict, hashes, and cited evidence
python -m auditor.cli explain adv-039

# Run Pre-Dial Gate or Post-Call Audit on custom JSONL files
python -m auditor.cli pre-dial data/sample_calls.jsonl
python -m auditor.cli audit data/sample_calls.jsonl --out-dir output/
```

See [SUBMISSION.md](SUBMISSION.md) for the full technical write-up, benchmarks, scaling analysis, and AI audit log.