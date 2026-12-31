# Runbook 01 — False-Positive Containment Cascade

**Triggers:** Sudden HTTP 5xx > 5% on `benign-loadgen`, repeated pod isolations, or `MANUAL_REVIEW_REQUIRED` alert from ADR-012 auto-rollback.

1. **Halt further automated actions (Tier 2 kill switch, < 1 s):**
   - Flip `kill_switch_active=true` in OPA admin endpoint (host shell only).
2. **Confirm kernel enforcement vs. quarantine NetPol:**
   ```bash
   kubectl get networkpolicy -n range-dev -n range-prod -l aegis.loop/managed=true
   kubectl get tracingpolicy,tracingpolicynamespaced -A
   ```
3. **Remove faulty quarantine NetPol or revert offending `TracingPolicyNamespaced`:**
   ```bash
   kubectl delete networkpolicy -n range-dev -l aegis.loop/managed=true
   # Only if a newly promoted Tetragon policy caused false kills:
   kubectl delete tracingpolicynamespaced -n range-dev <offending-policy-name>
   ```
4. **Restore service & verify health:** Confirm `benign-loadgen` 5xx drops below 1% for 5 minutes.
5. **Post-incident:** Record offending `policy_name` / `trace_id`, add the benign request pattern as a regression test in `ebpf-policies/` or `blue-mesh/eval/`, and re-verify in observe mode before resetting Tier 2 kill switch.
