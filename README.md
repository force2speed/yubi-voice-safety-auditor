# Yubi Engineering Campus Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

Offline-first, fail-closed compliance auditor for AI loan-recovery voice calls, aligned with the RBI recovery directions effective **1 January 2027** (with per-rule effective dates supporting pre-2027 MFI rules).

## Architecture Flow
`Call Record (JSON)` $\rightarrow$ `Schema & ASR Confidence Gate (Fail-Closed)` $\rightarrow$ `Versioned Deterministic Rule Engine` $\rightarrow$ `Calibrated Char n-gram TF-IDF + One-Way Cue Phrases` $\rightarrow$ `Priority-Protected Review Queue` $\rightarrow$ `SQLite WAL Hash-Chained Ledger` $\rightarrow$ `Static HTML Report`

## One-Command Execution (Under 3 Minutes)

```bash
make run