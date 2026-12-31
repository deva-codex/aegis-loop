# Runbook 03 — Model API Outage

**Triggers:** `CircuitOpenError` (3 consecutive `429`/`5xx`/timeouts) or vendor status incident.

1. **Confirm deterministic blocking is unaffected (Invariant 3):**
   ```bash
   kubectl get ds -n kube-system tetragon
   kubectl get ds -n telemetry falco
   kubectl exec -n kube-system ds/tetragon -c tetragon -- tetra getevents -o compact | head -n 10
   ```
2. **Keep Blue in AL1 degraded mode:** `ModelRouter` automatically pauses LLM calls for 300 s cooldown while Redpanda + Wazuh continue alerting.
3. **Optional failover:** Swap provider env vars (`AEGIS_TRIAGE_MODEL`, `AEGIS_FRONTIER_MODEL`) in `blue-mesh` to another allowlisted base URL (`https://api.openai.com` or `https://generativelanguage.googleapis.com`) — **no code change required** (ADR-004).
4. **Verify recovery:** Wait for circuit breaker cooldown; run one synthetic health ping incident and confirm MLflow OTel span latency and token accounting look normal.
