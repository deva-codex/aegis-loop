# AEGIS-LOOP — Phase 1: Charter & Architecture

> **Status:** Complete (saved from Phase 1 design review)  
> **Date:** 2026-12-31  
> **Ledger:** See [build-ledger.yaml](build-ledger.yaml)

## 1. Project Charter

| Field | Specification |
| :--- | :--- |
| **Codename** | **AEGIS-LOOP** |
| **Mission** | Open-source, reproducible, closed-loop purple-team platform: attack missed -> rule/policy drafted -> tested against attack + benign traffic -> human approves (AL3) -> same attack replayed and detected/blocked -> tamper-evident audit trail under one trace ID. |
| **Target Threat Profile** | AI-accelerated multi-stage attacks against Kubernetes microservices (container-escape primitives, credential/token theft, lateral movement, exfiltration) and adversarial attacks against the SOC itself (log-borne prompt injection, retrieval poisoning, alert-flood budget exhaustion, remediation cascades, rogue agents). |
| **Autonomy Ceiling** | **AL3 (Verify, then ask)** in `range-prod`. **AL4 (Bounded auto)** off by default; allowed only in `range-dev` for allowlisted, reversible, TTL-bounded actions with health-based auto-rollback. |
| **Hardware Envelope** | 1 machine: 8 CPU cores, 32 GB RAM, 200 GB disk, no GPU. Dedicated Ubuntu 24.04 LTS VM (26 GiB RAM, 8 vCPU, 160 GB disk) running single-node `k3s`; never installed directly on the host. |
| **Model & Cost Envelope** | Hybrid behind one swappable native `ModelRouter` adapter (low-cost API triage + frontier API RCA/drafting; optional local Ollama 3B/4B benchmark profile). Hard cap: **$30/mo** ($27.00 kill-switch), **$0.50/incident**. |
| **Core Stack** | `k3s v1.36.8+k3s1`, `Tetragon v1.8.0`, `Falco v0.45.2`, `Vector v0.57.0`, `Redpanda v26.3.2`, `Wazuh 5.0.0` (embedded OpenSearch 3), `OCSF v1.10.0`, `pySigma v2.5.0`, `Caldera 5.3.0`, `LangGraph 1.3.6` + `langchain 1.7.1` (`[mcp]`), `FastMCP 4.2.11`, `OPA v1.23.3`, `PostgreSQL 17.x`, `MLflow 3.19.0`, `OTel GenAI v0.1.0`. |
| **Out of Scope** | Attacking real systems, authoring real exploits or malware, multi-cluster enterprise deployment, autonomous irreversible production actions. |

## 2. Architectural Invariants

1. **Models propose; deterministic code authorises** (OPA `v1.23.3` out-of-process gate).
2. **Telemetry is hostile input** (tool-less `Triage` node; typed DTO + evidence IDs only).
3. **No model in the blocking path** (Tetragon eBPF + Falco run independently of LLMs).
4. **Red cannot leave the range** (default-deny NetworkPolicy + VM firewall + scoped creds; failing egress test).
5. **Containment is bounded** (reversible, scoped, rate-limited, TTL-expiring, health-based rollback).
6. **Agents cannot touch their own controls** (kill switch, OPA Rego, hash-chained ledger isolated by namespace/mount/DB role).
7. **Audit decisions, not hidden reasoning** (input hashes, evidence IDs, model/prompt versions, tool calls, OPA verdicts, short rationale).

## 3. Resource Summary (Default Profile)

| Metric | Default Profile | VM Allocation | Headroom |
| :--- | :---: | :---: | :---: |
| RAM | 14.8 GiB | 26.0 GiB (of 32 GB host) | 43.1% VM / 53.8% Host |
| CPU (req) | 6.1 cores | 8.0 vCPU | 23.8% |
| Disk | 136.5 GB | 160 GB VM (of 200 GB host) | 31.8% Host |

Optional profiles: `--profile ui` (+1.0 GiB RAM, +0.3 CPU), `--profile local-llm` (+4.5 GiB RAM, +4-6 CPU burst — benchmark only).

## 4. Key Architecture Decisions (ADRs)

- **ADR-001:** Single-node `k3s v1.36.8+k3s1` (Flannel, Traefik disabled) inside dedicated Ubuntu 24.04 LTS VM (kernel >= 6.8, BTF enabled).
- **ADR-002:** Standalone `Tetragon v1.8.0` (`Override` + `Sigkill` on kprobe/LSM) + `Falco v0.45.2` (`modern_ebpf`).
- **ADR-003:** `Wazuh 5.0.0` (embedded OpenSearch 3 + native Sigma engine) as sole SIEM; reject separate OpenSearch, ClickHouse 26.8 LTS, and self-hosted Langfuse v4.x (16 GiB min).
- **ADR-004:** Thin native `ModelRouter` over official SDKs only; reject LiteLLM due to March (`v1.82.7`/`v1.82.8`) and October (`v1.107.0`) 2026 supply-chain attacks.
- **ADR-005:** Single-process `LangGraph 1.3.6` + `FastMCP 4.2.11` boundary servers; defer A2A; reject in-process `mitre/mcp` in favor of OPA-gated external `caldera-mcp`.
- **ADR-006:** `Redpanda v26.3.2` (`--smp 1 --memory 1G --overprovisioned`) behind `EventBus` interface (note BSL 1.1; Apache Kafka KRaft documented as OSI drop-in).
- **ADR-007:** `MLflow 3.19.0` (OTel GenAI `v0.1.0`) + shared `PostgreSQL 17.x` with isolated DBs/roles (`langgraph`, `mlflow`, `ledger`).
- **ADR-008:** Canonical Sigma YAML dual-tested in Phase 5 (Wazuh 5.0.0 WCS native Sigma engine + `pySigma v2.5.0` OpenSearch DSL).

## 5. Red Review Highlights

1. **RAM/CPU oversubscription OOM risk** — mitigated via lean default profile, JVM/Seastar caps, optional `ui` and `local-llm` profiles.
2. **Single-node shared kernel limits Red isolation** — mitigated via synthetic non-exploit abilities, dedicated VM, default-deny egress; full kernel isolation deferred to cloud scale-out (Kata/Firecracker/separate node pools).
3. **Middleware supply chain & Wazuh 5.0.0 maturity** — LiteLLM dropped; `mitre/mcp` replaced by external wrapper; Wazuh `4.14.x` fallback documented if `5.0.0` blocks demo.
