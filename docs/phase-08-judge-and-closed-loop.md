# AEGIS-LOOP — Phase 8: Judge & Closed Loop

## Feedback-Loop Diagram

```mermaid
flowchart LR
    RUN["Caldera Scenario S1 (Baseline)"] --> MISS["Missed Step Identified (T1552.001)"]
    MISS --> DRAFT["Blue Detection Engineer Drafts Observe Policy"]
    DRAFT --> LINT["AST Blast-Radius Linter + Sandbox Attack/Benign Test"]
    LINT --> PR["Deterministic PR Scorecard (Auto-Merge Disabled)"]
    PR --> AL3["Human AL3 Approval Token"]
    AL3 --> ENF["Tetragon v1.8.0 Promote Enforce (Override + Sigkill)"]
    ENF --> REPLAY["Judge Replays S1 (Ground Truth vs. Stream)"]
    REPLAY --> SCORE["Scorecard: MTTD, MTTR, Coverage Delta, P/R/FPR, Cost"]
    SCORE --> LEDGER["Hash-Chained Audit Ledger + Ed25519 Checkpoint"]
```

## Timing Definitions
- `MTTD_stream`: first matching OCSF event in Redpanda − Caldera ability start (target < 5 s)
- `MTTD_indexer`: first Wazuh 5.0.0 indexer finding − Caldera ability start (tracked separately)
- `MTTR`: verified block/containment confirmed − Caldera ability start
- `Enforcement latency`: Tetragon Override/Sigkill event timestamp − syscall attempt timestamp

## Deliverables
- `purple-judge/scorer.py`, `ledger_writer.py`, `closed_loop.py`, `api.py`
- `tests/test_phase8_judge.py`
