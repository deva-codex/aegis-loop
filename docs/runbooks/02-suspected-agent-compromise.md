# Runbook 02 — Suspected Agent Compromise (ASI01 / ASI03 / ASI10)

**Triggers:** Repeated `TRIAGE_NODE_FORBIDDEN`, `PROTECTED_NAMESPACE`, or `CALLER_NOT_AUTHORIZED` OPA denies; prompt hash mismatch; unexpected loop hitting step 15.

1. **Execute Tier 3 kill switch immediately (< 10 s):**
   ```bash
   bash infra/scripts/emergency-stop.sh
   ```
   *Tetragon, Falco, Wazuh, and PostgreSQL ledger stay running (Invariant 3).*
2. **Preserve forensic trail & verify ledger hash chain:**
   - Export rows for affected `trace_id` from `purple-judge` PostgreSQL `audit_ledger` and verify `verify_hash_chain()`.
   - Verify the latest detached Ed25519 checkpoint in `ledger_checkpoints`.
3. **Check for unauthorised control drift:**
   ```bash
   python3 infra/scripts/check_policy_drift.py
   git status && git diff purple-judge/policies/ blue-mesh/prompts/
   ```
4. **Rotate credentials:** Rotate `blue-mesh/llm-api-credentials`, `red-plane/caldera-api-secrets`, and SPIRE SVIDs if workload identity breach is suspected.
5. **Recovery:** Rebuild `blue-mesh` image from verified Cosign-signed commit, add the exploit input to `blue-mesh/eval/labeled_incidents.jsonl`, re-run `pytest`, then scale `blue-mesh` back to 1.
