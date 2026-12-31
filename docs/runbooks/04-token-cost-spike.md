# Runbook 04 — Token Cost Spike / Alert Flood

**Triggers:** Per-incident spend hits \$0.25 soft warn or \$0.50 hard stop, hourly calls hit 60, or monthly spend approaches **\$27.00 kill-switch**.

1. **Verify Tier 1 soft pause activated:** Check MLflow traces filtered by `aegis.cost_usd` and confirm no new mutating LLM calls run while eBPF enforcement stays active.
2. **Identify the flood source:** Inspect Redpanda consumer lag and top `(namespace, pod_template, rule_id)` keys in `AlertPriorityQueue` / Wazuh `ocsf-aegis-*`.
3. **Stop noisy event loop:**
   - If benign traffic triggered a chatty rule, move that policy back to suppressed/tuned observe mode or widen coalescing window from 60 s to 300 s.
   - If hostile S3/flood traffic originated in `range-dev`, confirm `worker`/`gateway` rate limits or isolate source pod (`AL3`).
4. **Reconcile billing:** Cross-check `ModelRouter.month_to_date_usd` against vendor billing console and update `blue-mesh/config/model_pricing.yaml` if vendor rates drifted.
5. **Do NOT raise \$27.00 kill-switch** without diagnosing the root cause.
