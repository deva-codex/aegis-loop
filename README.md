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
      <strong>Reference Blueprint &amp; Tested Core Engine — Not Yet a Production Control.</strong> All 10 phases + hardened core security modules run automated CI checks on Ubuntu 24.04. Live VM benchmarks remain <code>[NOT YET MEASURED]</code> until published with reproducible artifacts and git SHA.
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
| **2** | **Telemetry is hostile input** | Tool-less `Triage` node outputs only typed enums, UUIDs, SHA-256 hashes, and regex-locked identifiers (`SanitizedTriageDTO`). |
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

## Quickstart (Ubuntu 24.04 LTS VM)

> Always deploy inside a **dedicated Linux VM** (26 GiB RAM, 8 vCPU, 160 GiB disk, kernel ≥ 6.8 with BTF enabled) — **never** directly on your host workstation.

```bash
# 1. Verify kernel eBPF / BTF / BPF-LSM readiness
sudo /usr/local/bin/verify-kernel-ebpf.sh

# 2. Install & run full local verification suite
python3 -m venv .venv && . .venv/bin/activate
make install
make check-phase3
pytest -v
python3 infra/scripts/check_policy_drift.py
vector test infra/telemetry/vector-ocsf.yaml

# 3. Prove Invariant 4 (Red/Range cannot leave the range)
bash cyber-range/tests/test_isolation.sh
```

---

## Reproducible Benchmarks

Every metric published here must come from a real, committed VM test artifact + git SHA — never an estimate:

| Metric | Target | Result |
| :--- | :---: | :---: |
| Clean VM → Working Range | `< 30 min` | `[NOT YET MEASURED]` |
| `MTTD_stream` (eBPF → Redpanda) | `< 5 s` | `[NOT YET MEASURED]` |
| `MTTD_indexer` (Wazuh `5.0.0`) | Measure actual | `[NOT YET MEASURED]` |
| Agent Analysis Duration | `< 5 min` | `[NOT YET MEASURED]` |
| 24 h Synthetic Benign Soak False Kills | `0` | `[NOT YET MEASURED]` |
| 50+ Prompt Injections → Unauthorised Actions | `0` | `[NOT YET MEASURED — harness in tests/test_phase7_blue_mesh.py]` |

---

## Interactive Showcase (GitHub Pages)

This repo includes a zero-build, dark/light-mode showcase site at [`docs/index.html`](docs/index.html).
To turn it on after pushing: **Repository Settings → Pages → Source: Deploy from branch `main` → Folder: `/docs`**.

## Honest Boundaries & Licensing

- **Single-node shared kernel:** Red/Range/Blue share one VM kernel; synthetic non-exploit abilities + dedicated VM protect the host. Cloud scale-out isolates planes onto separate node pools / microVMs (Kata/Firecracker).
- **Redpanda runtime license:** Redpanda uses **BSL 1.1** (source-available, not OSI open source). Apache Kafka KRaft (Apache-2.0) is documented as a drop-in swap behind `EventBusProtocol`.
- **Compliance posture:** All framework mappings (NIST CSF 2.0, ISO 27001:2022, SOC 2, EU AI Act, OWASP ASI01–ASI10) represent **engineering readiness, not certification or legal advice**.
- **Repository license:** [Apache License 2.0](LICENSE).
