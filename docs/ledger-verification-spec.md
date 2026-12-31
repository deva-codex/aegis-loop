# Audit Ledger Verification Specification

Implementation: [`purple-judge/ledger_writer.py`](../purple-judge/ledger_writer.py) · Contract: [`contracts/audit.py`](../contracts/audit.py)

## 1. Canonical Entry Serialization
Given an `AuditEntry` object `e`:
1. Remove the `entry_hash` field (`e_body`).
2. Serialize with UTF-8 JSON: `sort_keys=True`, `separators=(",", ":")`, `ensure_ascii=True`.
3. Compute `entry_hash = SHA-256(canonical_bytes).hexdigest()` (64 lowercase hex characters).

## 2. Chain Verification Algorithm
1. Initialize `expected_prev = "0" * 64` (`GENESIS_HASH`).
2. Fetch all ledger rows sorted by `sequence_no ASC`.
3. For index `i`, entry `e_i`:
   - Require `e_i.sequence_no == i` (detects deletions / gaps).
   - Require `e_i.prev_hash == expected_prev` (detects reordering / insertions).
   - Recompute `H = SHA-256(canonical(e_i without entry_hash))`.
   - Require `e_i.entry_hash == H` (detects field tampering).
   - Advance `expected_prev = H`.

## 3. Detached Checkpoint Verification
1. Confirm `checkpoint.up_to_seq < len(entries)`.
2. Confirm `entries[checkpoint.up_to_seq].entry_hash == checkpoint.tip_hash`.
3. Construct signing payload bytes: `"{up_to_seq}:{tip_hash}:{created_at.isoformat()}"`.
4. Verify detached **Ed25519** signature using the out-of-band public key (strict mode rejects `TEST-` unsigned tags).

## 4. Periodic Verifier CLI
```bash
python3 purple-judge/ledger_writer.py /path/to/ledger.db
# Or via Prometheus gauge: aegis_ledger_integrity_ok == 1
```
Alert `AegisLedgerIntegrityBroken` (`infra/telemetry/prometheus-alerts.yaml`) triggers Runbook 02 on `0`.
