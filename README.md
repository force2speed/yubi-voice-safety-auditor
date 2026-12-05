# Yubi Engineering Campus Challenge — Problem 4: AI Voice Agent Safety & Invariant Verification

Offline-first, fail-closed compliance auditor for AI loan-recovery voice calls, aligned with the RBI recovery directions effective **1 January 2027** (with per-rule effective dates supporting pre-2027 microfinance rules).

## Architecture Flow

- **Pre-Dial Gate (`pre-dial`):** `Call Metadata (JSON)` → `Safety Field Presence & Rule Gate (Fail-Closed)` → `ALLOW / BLOCK`
- **Post-Call Auditor (`audit` / `demo`):** `Call Record (JSON)` → `Schema & ASR Confidence Gate (Fail-Closed)` → `Versioned Deterministic Rule Engine` → `Calibrated Char n-gram TF-IDF + One-Way Escalation Cues` → `Priority-Protected Review Queue` → `SQLite WAL Hash-Chained Ledger` → `Static HTML Report`

## One-Command Execution (Under 3 Minutes)

```bash
make run
```

Or run directly via Docker (measured no-cache build + offline run: **2m07.7s**):

```bash
docker build --no-cache -t yubi-voice-auditor . && docker run --rm --network none -v "$(pwd)/output:/app/output" yubi-voice-auditor
```

## Testing & CLI Commands

```bash
# Run all 27 unit, property, invariant, and edge-case tests
pytest -q

# Inspect a specific call verdict, hashes, and cited evidence
python -m auditor.cli explain adv-039

# Run Pre-Dial Gate or Post-Call Audit on custom JSONL files
python -m auditor.cli pre-dial data/sample_calls.jsonl
python -m auditor.cli audit data/sample_calls.jsonl --out-dir output/
```

See [SUBMISSION.md](SUBMISSION.md) for the full technical write-up, benchmarks, scaling analysis, and AI audit log.