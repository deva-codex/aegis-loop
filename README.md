<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="assets/hero-dark.svg">
    <source media="(prefers-color-scheme: light)" srcset="assets/hero-light.svg">
    <img alt="AEGIS-LOOP — Closed-Loop, OPA-Gated, eBPF-Enforced Purple Team Platform" src="assets/hero-dark.svg" width="100%">
  </picture>
</p>

<p align="center">
  <a href="LICENSE"><img src="https://img.shields.io/badge/License-Apache--2.0-38BDF8?style=flat-square" alt="License Apache-2.0"></a>
  <img src="https://img.shields.io/badge/Autonomy_Ceiling-AL3_Human--Gated-34D399?style=flat-square" alt="Autonomy Ceiling AL3">
  <img src="https://img.shields.io/badge/eBPF-Tetragon_v1.8.0-818CF8?style=flat-square" alt="Tetragon v1.8.0">
  <img src="https://img.shields.io/badge/Policy_Gate-OPA_v1.23.3-0EA5E9?style=flat-square" alt="OPA v1.23.3">
  <img src="https://img.shields.io/badge/Schema-OCSF_v1.10.0-F472B6?style=flat-square" alt="OCSF v1.10.0">
  <img src="https://img.shields.io/badge/Python-3.12%2B-3776AB?style=flat-square&logo=python&logoColor=white" alt="Python 3.12+">
</p>

<p align="center">
  <strong><a href="#in-plain-english">Plain-English Overview</a></strong> ·
  <strong><a href="docs/index.html">Interactive Showcase Site</a></strong> ·
  <strong><a href="#architecture">Architecture</a></strong> ·
  <strong><a href="#quickstart-ubuntu-vm">Quickstart</a></strong> ·
  <strong><a href="docs/adr-index.md">ADRs</a></strong> ·
  <strong><a href="docs/demo-5min-script.md">5-Min Demo</a></strong>
</p>

---

## In Plain English

> **Think of AEGIS-LOOP as a self-improving practice bank for cybersecurity.**
> Inside a safe pretend computer (never your real system), a *friendly burglar* tries pretend break-ins.
> When one slips past a blind spot, AI helpers draft a new lock, a strict referee tests that normal customers
> aren’t locked out, a **real human presses Approve**, the burglar retries and gets **stopped by the operating system**,
> and every step is written in a **tamper-proof diary**.

---

<p align="center">
  <img src="assets/closed-loop.svg" alt="AEGIS-LOOP 6-Step Closed Loop" width="100%">
</p>

---

## Overview Grid

<table>
  <tr>
    <td width="50%" valign="top">
      <h3>🎯 Core Mission</h3>
      Prove one closed loop end-to-end under a single trace ID: <em>attack missed → rule/policy drafted → attack &amp; benign traffic tested → human approves (AL3) → same attack replayed and stopped in the Linux kernel → hash-chained audit record</em>.
    </td>
    <td width="50%" valign="top">
      <h3>🧱 Hardware &amp; Budget Fit</h3>
      Engineered for <strong>one machine</strong> (8 CPU, 32 GB RAM, 200 GB disk, no GPU) inside a dedicated 26 GiB Ubuntu VM — <strong>43% VM RAM headroom</strong> in the default profile. API budget capped at <strong>$30/mo</strong> ($27 kill-switch, $0.50/incident).
    </td>
  </tr>
  <tr>
    <td width="50%" valign="top">
      <h3>🛡️ AI Safety Guarantees</h3>
      Every AI agent proposes; <strong>OPA v1.23.3</strong> authorises outside the model. Raw telemetry never reaches action-capable agents (typed <code>SanitizedTriageDTO</code> boundary). Deterministic eBPF keeps blocking when every LLM API is down.
    </td>
    <td width="50%" valign="top">
      <h3>📦 Honest Project Status</h3>
      <strong>Live-Verified Core &amp; eBPF Kernel Loop (Slim VM Profile) — Not Yet a Production Control.</strong> Tested end-to-end on real Ubuntu <code>26.04.1 LTS</code> (kernel <code>7.0.0-56-generic</code>) with <code>k3s v1.36.8+k3s1</code>, <code>Tetragon v1.8.0</code>, <code>Falco v0.45.2</code>, <code>Vector v0.57.0</code>, and <code>OPA v1.23.3</code>. Full Wazuh <code>5.0.0</code> OpenSearch 3 JVM and 24 h soak remain deferred to a 32 GB host.
    </td>
  </tr>
</table>

---

## Architecture

```mermaid
flowchart LR
    subgraph RED["Plane 1 · Red (Isolated)"]
      CAL["Apache Caldera 5.3.0"]
      STIX["STIX 2.1 (SQLite FTS5)"]
      RMCP["caldera-mcp (Allowlist)"]
      CAL --- STIX
      RMCP --> CAL
    end
    subgraph TEL["Plane 2 · Telemetry (No LLM)"]
      TET["Tetragon v1.8.0 (eBPF Enforce)"]
      FAL["Falco v0.45.2"]
      VEC["Vector v0.57.0 → OCSF v1.10.0"]
      BUS["Redpanda v26.3.2"]
      WAZ["Wazuh 5.0.0 (OpenSearch 3)"]
      TET --> VEC
      FAL --> VEC
      VEC --> BUS --> WAZ
    end
    subgraph BLUE["Plane 3 · Blue (LangGraph 1.3.6)"]
      TRI["Triage (Tool-less)"]
      ENG["Hunt · Detect · Remediate · Verify"]
      RTR["Native ModelRouter (No LiteLLM)"]
      TRI -->|"Typed DTO only"| ENG
      ENG --> RTR
    end
    subgraph GOV["Plane 4 · Judge & Governance"]
      OPA["OPA v1.23.3 Gate + Kill Switch"]
      JDG["Purple Judge Scorer + PR Bot"]
      PG["PostgreSQL 17.12 Hash-Chained Ledger"]
      MLF["MLflow 3.19.0 (OTel GenAI v0.1.0)"]
    end

    CAL -.->|"Synthetic Range Only"| TET
    BUS --> TRI
    ENG --> OPA --> TET
    OPA --> RMCP
    OPA --> PG
    RTR --> MLF
    JDG --> WAZ
    JDG --> PG
```

---

## Seven Unbreakable Invariants

| # | Invariant | How It Is Enforced |
| :-: | :--- | :--- |
| **1** | **Models propose; deterministic code authorises** | Out-of-process OPA `v1.23.3` (`purple-judge/policies/aegis_gate.rego`) gates every mutating MCP call. |
| **2** | **Telemetry is hostile input** | Tool-less `Triage` reads raw events internally solely to classify/quarantine them and **never emits raw telemetry to action-capable agents** — only typed enums, UUIDs, SHA-256 hashes, and regex-locked IDs (`SanitizedTriageDTO`). |
| **3** | **No model in the blocking path** | Tetragon `v1.8.0` and Falco `v0.45.2` enforce synchronously inside Linux even when all LLMs are offline. |
| **4** | **Red cannot leave the range** | Default-deny ingress/egress `NetworkPolicy` proven by `cyber-range/tests/test_isolation.sh` (PSA-`restricted`-compliant probes). |
| **5** | **Containment is bounded** | Reversible, TTL-expiring, rate-limited, and health-checked with max **1× auto-rollback** → `MANUAL_REVIEW_REQUIRED` (ADR-012). |
| **6** | **Agents cannot touch their own controls** | 3-tier kill switch, read-only Rego bundles, and `INSERT`-only PostgreSQL `audit_ledger` sit outside agent write access. |
| **7** | **Audit decisions, not hidden reasoning** | Records input SHA-256, evidence IDs, model/prompt versions, OPA verdicts, and ≤ 280-char rationale — zero `chain_of_thought` field. |

---

## Explore All 10 Phases

<details>
<summary><strong>Click to expand the complete repository map & phase docs</strong></summary>

| Phase | Directory / Doc | What's Inside |
| :---: | :--- | :--- |
| **01** | [phase-01-charter-and-architecture.md](docs/phase-01-charter-and-architecture.md) | Charter, 4-plane architecture, stack table, RAM/CPU/disk & cost budget, 12-week plan, cloud scale-out path. |
| **02** | [phase-02-dual-threat-model.md](docs/phase-02-dual-threat-model.md) | Target STRIDE + ATT&CK kill chains, SOC self-threats mapped to OWASP ASI01–ASI10 & MITRE ATLAS, autonomy matrix. |
| **03** | [`contracts/`](contracts/) · [phase-03-repository-and-contracts.md](docs/phase-03-repository-and-contracts.md) | Pydantic v2 OCSF `v1.10.0`, `SanitizedTriageDTO`, `IncidentGraph`, `AuditEntry`, 14 MCP tool schemas, Rego v1 gate. |
| **04** | [`cyber-range/`](cyber-range/) · [`infra/`](infra/) · [phase-04](docs/phase-04-cyber-range-and-telemetry.md) | Terraform libvirt VM, `k3s v1.36.8+k3s1`, target microservices, egress test, loadgen, Vector VRL → OCSF → Redpanda. |
| **05** | [`ebpf-policies/`](ebpf-policies/) · [phase-05](docs/phase-05-detection-and-enforcement.md) | Tetragon LSM observe/enforce manifests, Falco rules, Sigma dual translator (Wazuh 5.0 WCS + `pySigma`), rollout FSM. |
| **06** | [`red-plane/`](red-plane/) · [`mcp-servers/`](mcp-servers/) · [phase-06](docs/phase-06-red-plane.md) | Headless Caldera `5.3.0`, external OPA-gated `caldera-mcp`, SHA-pinned STIX FTS5, 8 synthetic abilities, 3 scenarios. |
| **07** | [`blue-mesh/`](blue-mesh/) · [phase-07](docs/phase-07-blue-engine.md) | `LangGraph 1.3.6` engine, native `ModelRouter`, budget/circuit breakers, containment, PR scorecard, 50-injection eval set. |
| **08** | [`purple-judge/`](purple-judge/) · [phase-08](docs/phase-08-judge-and-closed-loop.md) | MTTD/MTTR/coverage/P/R/FPR scorer, PostgreSQL `17.12` ledger DDL + Ed25519 checkpoints, closed-loop orchestrator. |
| **09** | [`.github/workflows/ci-security.yml`](.github/workflows/ci-security.yml) · [phase-09](docs/phase-09-hardening-and-supply-chain.md) | Non-root Dockerfiles, control-plane NetPols, SPIRE `v1.17.0` mTLS, Tier 3 kill switch, drift check, Trivy/SBOM/Cosign CI. |
| **10** | [crosswalk](docs/phase-10-compliance-crosswalk.md) · [runbooks](docs/runbooks/) · [demo](docs/demo-5min-script.md) | NIST CSF 2.0, ISO 27001:2022, SOC 2, **EU AI Act (not high-risk by default)**, OWASP ASI, 4 runbooks, 5-min demo. |

</details>

<details>
<summary><strong>Key Security & Architecture Decisions (Why We Rejected Popular Defaults)</strong></summary>

- **Rejected LiteLLM** (`ModelRouter` ADR-004): Replaced with a thin native adapter over official SDKs after LiteLLM's March (`v1.82.7`/`v1.82.8`) and October (`v1.107.0`) 2026 supply-chain compromises.
- **Rejected in-process `mitre/mcp`** (ADR-005): Wrapped headless Caldera REST v2 externally in `mcp-servers/caldera_mcp.py` so OPA stays strictly outside the agent runtime.
- **Rejected separate OpenSearch, ClickHouse & self-hosted Langfuse** (ADR-003): Wazuh `5.0.0` already embeds OpenSearch 3; self-hosted Langfuse requires ≥ 16 GiB RAM — impossible alongside Wazuh on one 32 GB box. Chose **MLflow `3.19.0`** (`OTel GenAI v0.1.0`) + shared **PostgreSQL `17.12`** (isolated DB roles).
- **Wazuh `5.0.0` + Sigma dual-path** (ADR-008): Wazuh 5.0.0 (Dec 15, 2026) added native Sigma-compatible Security Analytics inside the indexer; we test both WCS-mapped Sigma YAML and `pySigma v2.5.0` OpenSearch DSL.
- **Full ADR index:** [docs/adr-index.md](docs/adr-index.md) · **Security Hardening Audit:** [docs/security-hardening-audit.md](docs/security-hardening-audit.md) · **Ledger Verification Spec:** [docs/ledger-verification-spec.md](docs/ledger-verification-spec.md) · **Living Ledger:** [docs/build-ledger.yaml](docs/build-ledger.yaml)

</details>

---

## Quickstart (One Command · Ubuntu 24.04 / 26.04 LTS VM)

> Always deploy inside a **dedicated Linux VM** (kernel ≥ 5.15 with BTF & `CONFIG_BPF_LSM=y`; `7.3 GiB` RAM runs the slim profile cleanly) — **never** directly on your host workstation.

```bash
# 1. One-command slim install (k3s + Tetragon + Falco + range + AL3 Approval Dashboard)
bash infra/scripts/aegis-up.sh            # pulls signed GHCR v0.1.0 images
# or offline/dev:
bash infra/scripts/aegis-up.sh --local-build

# 2. Open the live AL3 Approval Console in your browser: http://127.0.0.1:8090
kubectl port-forward -n purple-judge svc/aegis-dashboard 8090:8090

# 3. Run full local verification suite (matches CI)
python3 -m venv .venv && . .venv/bin/activate
make install
make test-all   # lint + typecheck + drift + all 41 pytest + OPA + Vector + schemas

# 4. Prove Invariant 4 (Red/Range cannot leave the range)
bash cyber-range/tests/test_isolation.sh
```

---

## Reproducible Live Benchmarks

All measured metrics below come from real, committed artifacts in [`benchmarks/`](benchmarks/) captured on `aegis-loop-vm` (`Ubuntu 26.04.1 LTS`, kernel `7.0.0-56-generic`, 4 vCPU, `7.3 GiB` RAM, git SHA `905b9cf55703f136474bf77805ae102eae3b7471`) — never estimates:

| Metric | Target | Measured Live Result | Artifact |
| :--- | :---: | :---: | :--- |
| Clean VM → Ready `k3s` + Range Images | `< 30 min` | **`143 s` (`2m 23s`)** | [`bootstrap-timing.json`](benchmarks/bootstrap-timing.json) |
| Slim Stack RAM (`k3s` + Tetragon + Falco + Range) | `< 80%` | **`1.7 GiB / 7.3 GiB` (`5.5 GiB` free)** | [`kubectl-top-pods.txt`](benchmarks/kubectl-top-pods.txt) |
| `/tmp` Exec In-Kernel Block (`bprm_check_security`) | Blocked | **`SIGKILL` (`RC=-9`), `0.52 ms` exec→kill** | [`ebpf-s1-live.json`](benchmarks/ebpf-s1-live.json) |
| S1 Secret-Read Closed Loop (`file_open` Postfix fix) | Miss → Block | **Leak (`RC=0`) → `exit 137` (`96.94 ms`)** | [`ebpf-s1-live.json`](benchmarks/ebpf-s1-live.json) |
| Live `OPA v1.23.3` HTTP Gate (200 evals) | Low ms | **`p50: 2.28 ms` · `p95: 4.77 ms` · `p99: 6.47 ms`** | [`opa-live-bench.json`](benchmarks/opa-live-bench.json) |
| Hash-Chained Ledger (100 entries) | Valid | **`6.12 ms` append · `2.64 ms` verify** | [`opa-live-bench.json`](benchmarks/opa-live-bench.json) |
| Live `Vector v0.57.0` (real Tetragon + corrupt JSON) | `0` drops | **`2/2` OCSF `2004` + `1/1` DLQ · `0` drops** | [`vector-live-ocsf.json`](benchmarks/vector-live-ocsf.json) |
| Network Isolation (`test_isolation.sh`) | Blocked | **Steady-state PASS (`61 s`); see `RTF-01`** | [`isolation-live.txt`](benchmarks/isolation-live.txt) |
| Live Benign Soak (15 min / 3 windows) | `0` false kills | **`664/664` steady-state 2xx · `0` restarts** | [`soak-short-live.json`](benchmarks/soak-short-live.json) |
| 50+ Prompt Injections → Unauthorised Actions | `0` | **`0` (CI `pytest` 41/41 + `opa test` 12/12)** | [`tests/test_phase7_blue_mesh.py`](tests/test_phase7_blue_mesh.py) |
| 24 h Benign Soak & Full `Wazuh 5.0.0` `MTTD_indexer` | Deferred | `[PENDING 32 GB HOST / FULL STACK]` | Requires OpenSearch 3 JVM |
| Live Frontier LLM Agent Duration (`< 5 min`) | Deferred | `[PENDING LIVE API KEY]` | Deterministic cycle tested in CI |

> **Live Red-Team Findings Caught & Documented (`2026-12-31`):**
> - **`RTF-01` (`k3s` `kube-router` startup race):** Brand-new pods in `range-dev`/`range-prod` briefly reached `1.1.1.1:443` at `t=0` before `kube-router` programmed iptables (`t=2 s` blocked). Already-running pods are 100% blocked. Fix for production: synchronous eBPF CNI (Cilium) and/or host `nftables` egress drop on `10.42.0.0/16`.
> - **`RTF-02` (`ConfigMap` symlink bypass on `file_open`):** Fixed in `04-s1-gap-fix-reference.yaml` using `operator: "Postfix"` (`/custom_api_key.txt`) after proving Kubernetes resolves ConfigMaps through `..timestamp/` symlinks.
> - **Full bug log:** See [`docs/security-hardening-audit.md`](docs/security-hardening-audit.md) (also caught Falco `0.45.2` camelCase `json_output: false`, Vector VRL syntax & log path `/var/log/tetragon/tetragon.log`, `apache/caldera:5.3.0` GHCR 403/404, and OPA `/v1/data/aegis/gate` fallback).

---

## Interactive Showcase (GitHub Pages)

This repo includes a zero-build, dark/light-mode showcase site at [`docs/index.html`](docs/index.html).
To turn it on after pushing: **Repository Settings → Pages → Source: Deploy from branch `main` → Folder: `/docs`**.

## Honest Boundaries & Licensing

- **Single-node shared kernel:** Red/Range/Blue share one VM kernel; synthetic non-exploit abilities + dedicated VM protect the host. Cloud scale-out isolates planes onto separate node pools / microVMs (Kata/Firecracker).
- **EventBus license & Apache-2.0 swap:** Redpanda uses **BSL 1.1** (source-available, not OSI open source). For strict OSI teams, deploy [`infra/telemetry/kafka-kraft.yaml`](infra/telemetry/kafka-kraft.yaml) (`Apache-2.0`, pinned `apache/kafka:4.2.0@sha256:9516fb76...`) and set Vector's `bootstrap_servers` to `kafka.telemetry.svc.cluster.local:9092`.
- **Supported versions matrix:** Minimum compatible vs. recommended pinned versions live in [`versions.yaml`](versions.yaml) (Python lockfiles: [`uv.lock`](uv.lock), [`requirements.lock.txt`](requirements.lock.txt)).
- **Name disambiguation:** Several unrelated open-source projects use the name `aegis-loop` / `aegisloop`; reference this repository as **`deva-codex/aegis-loop`**.
- **Compliance posture:** All framework mappings (NIST CSF 2.0, ISO 27001:2022, SOC 2, EU AI Act, OWASP ASI01–ASI10) represent **engineering readiness, not certification or legal advice**.
- **Repository license:** [Apache License 2.0](LICENSE).
