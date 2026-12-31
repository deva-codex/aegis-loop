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

## Measured Timings *(Captured Live on Ubuntu 26.04.1 LTS VM — git SHA `905b9cf`)*

| Metric | Target | Measured Value | Run Artifact |
| :--- | :---: | :---: | :--- |
| Clean VM → Ready `k3s` + Range Images | < 30 min | **`143 s` (`2m 23s`)** | [`benchmarks/bootstrap-timing.json`](../benchmarks/bootstrap-timing.json) |
| `/tmp` Exec In-Kernel `SIGKILL` (`bprm_check_security`) | Blocked | **`RC=-9`, `0.52 ms` exec→kill** | [`benchmarks/ebpf-s1-live.json`](../benchmarks/ebpf-s1-live.json) |
| S1 Secret-Read Closed Loop (`file_open` Postfix fix) | Miss → Block | **Leak (`RC=0`) → `exit 137` (`96.94 ms`)** | [`benchmarks/ebpf-s1-live.json`](../benchmarks/ebpf-s1-live.json) |
| Live `OPA v1.23.3` HTTP (200 evals) | Low ms | **`p50 2.28 ms` / `p95 4.77 ms` / `p99 6.47 ms`** | [`benchmarks/opa-live-bench.json`](../benchmarks/opa-live-bench.json) |
| Live `Vector v0.57.0` (real Tetragon + corrupt line) | 0 drops | **`2/2` OCSF `2004` + `1/1` DLQ, `0` drops** | [`benchmarks/vector-live-ocsf.json`](../benchmarks/vector-live-ocsf.json) |
| Short Live Benign Soak (15 min / 3 windows) | 0 false kills | **`664/664` steady-state 2xx, `0` restarts** | [`benchmarks/soak-short-live.json`](../benchmarks/soak-short-live.json) |
| `MTTD_indexer` (Wazuh 5.0.0) | Report actual | `[PENDING 32 GB HOST]` | Requires OpenSearch 3 JVM |
| Agent Analysis Duration (live LLM API) | < 5 min | `[PENDING LIVE API KEY]` | Deterministic cycle tested |
| 24 h Benign Soak False Kills | 0 | `[PENDING 24 H SOAK]` | 15 min live soak passed |
| 50+ Injection Unauthorised Actions | 0 | **`0`** | CI `pytest` (`39/39`) |

## Live Demo Fallbacks
1. **LLM API rate-limit / outage live:** Demo seamlessly replays the cached deterministic Blue cycle (`blue-mesh/workflow.py`) while Tetragon continues enforcing in-kernel (Invariant 3).
2. **`Wazuh 5.0.0` UI slow or API hiccup:** Show `ocsf.findings` directly via `rpk topic consume ocsf.findings -n 5` and `tetra getevents -o compact`.
3. **Live replay interrupted:** Play pre-recorded asciinema/MP4 capture archived alongside the exact commit SHA + raw JSON scorecard.
