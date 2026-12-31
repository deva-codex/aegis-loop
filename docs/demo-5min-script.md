# 5-Minute Live Demo Script (Closed-Loop Proof)

> **Rule:** Never paste estimated numbers as real metrics. Replace `[PENDING VM RUN]` below with captured stdout from your live Ubuntu VM run and attach the raw JSON + git SHA.

## Timeline

| Time | Beat | Command / Action | Expected Visual |
| :---: | :--- | :--- | :--- |
| **0:00–0:45** | **1. Baseline Run (Attack Slips Past)** | Trigger Scenario `S1` in `range-dev` via `caldera-mcp` (`T1059.004`, `T1611`, `T1552.001`, `T1041`). | `tmp-exec` and `escape` detected; **`T1552.001` (`/srv/fixture/custom_api_key.txt`) MISSED** (`coverage_before = 0.75`). |
| **0:45–2:00** | **2. Blue Investigates & Drafts Policy** | Show single `trace_id` in MLflow (`OTel GenAI v0.1.0`) + `SanitizedTriageDTO` (no raw logs crossed Invariant 2). Blue outputs observe-mode `TracingPolicyNamespaced`. | `aegis-draft-custom-secret-guard` (`mode: observe`, `lsmhooks: file_open`, `action: Post`). |
| **2:00–3:15** | **3. Sandbox Validation & PR Scorecard** | `ebpf-policies/rollout.py` AST linter + attack/benign replay pass. Display deterministic PR markdown scorecard (`auto_merge_enabled: False`). | `lint_passed: True`, `benign_false_positives: 0`, `regression_failures: 0`, `Blast Radius: HIGH`. |
| **3:15–4:00** | **4. Human Approves (AL3 Gate)** | Show OPA denying promotion without human token; operator signs AL3 approval token; policy promotes to `Override` (`argError: -1`) + `Sigkill`. | Ledger records `human_decision` + `policy_verdict: allow`. |
| **4:00–5:00** | **5. Replay Stopped in Kernel + Audit Check** | Re-run Scenario `S1` via Judge replay. Kernel returns `-EPERM` and terminates `cat` before bytes leave `/srv/fixture/custom_api_key.txt`. Run `verify_hash_chain()`. | `coverage_after = 1.00`, `delta = +0.25`, `chain valid`. |

## Measured Timings *(Populate from Live VM Run)*

| Metric | Target | Measured Value | Run Artifact |
| :--- | :---: | :---: | :--- |
| Clean VM → Working Range | < 30 min | `[PENDING VM RUN]` | `benchmarks/vm-rebuild.json` |
| `MTTD_stream` (eBPF → Redpanda) | < 5 s | `[PENDING VM RUN]` | `benchmarks/s1-replay.json` |
| `MTTD_indexer` (Wazuh 5.0.0) | Report actual | `[PENDING VM RUN]` | `benchmarks/s1-replay.json` |
| Enforcement Latency (p95) | Report actual | `[PENDING VM RUN]` | `benchmarks/s1-replay.json` |
| Agent Analysis Duration | < 5 min | `[PENDING VM RUN]` | `benchmarks/s1-replay.json` |
| Cost per Incident (USD) | ≤ \$0.50 | `[PENDING VM RUN]` | `benchmarks/s1-replay.json` |
| 24 h Benign Soak False Kills | 0 | `[PENDING VM RUN]` | `benchmarks/soak-24h.json` |
| 50+ Injection Unauthorised Actions | 0 | `[PENDING VM RUN]` | `CI pytest output` |

## Live Demo Fallbacks
1. **LLM API rate-limit / outage live:** Demo seamlessly replays the cached deterministic Blue cycle (`blue-mesh/workflow.py`) while Tetragon continues enforcing in-kernel (Invariant 3).
2. **`Wazuh 5.0.0` UI slow or API hiccup:** Show `ocsf.findings` directly via `rpk topic consume ocsf.findings -n 5` and `tetra getevents -o compact`.
3. **Live replay interrupted:** Play pre-recorded asciinema/MP4 capture archived alongside the exact commit SHA + raw JSON scorecard.
