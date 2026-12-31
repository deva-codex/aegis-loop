# Architecture Decision Records (ADR Index)

| ID | Decision | Status |
| :--- | :--- | :---: |
| **ADR-001** | Single-node `k3s v1.36.8+k3s1` (Flannel + `kube-router` NetPol, Traefik disabled) inside dedicated Ubuntu 24.04 LTS VM (26 GiB RAM, 8 vCPU, 160 GiB disk, kernel ≥ 6.8, BTF enabled). | Accepted |
| **ADR-002** | Standalone `Cilium Tetragon v1.8.0` (`Override` + `Sigkill` on kprobe/LSM) + `Falco v0.45.2` (`modern_ebpf`); no Cilium CNI replacement. | Accepted |
| **ADR-003** | `Wazuh 5.0.0` (embedded OpenSearch 3 + native Sigma engine) as sole SIEM; reject separate OpenSearch, ClickHouse `26.8 LTS`, and self-hosted Langfuse `v4.x` (16 GiB RAM min). | Accepted |
| **ADR-004** | Thin native Python `ModelRouter` over official SDKs only; reject LiteLLM (Mar & Oct 2026 supply-chain attacks); \$30/mo cap (\$27 kill-switch), \$0.50/incident. | Accepted |
| **ADR-005** | Single-process `LangGraph 1.3.6` + `FastMCP 4.2.11` boundary servers; defer A2A; reject in-process `mitre/mcp` in favor of OPA-gated external `caldera-mcp`. | Accepted |
| **ADR-006** | `Redpanda v26.3.2` (`--smp 1 --memory 1G --overprovisioned`) behind `EventBusProtocol` (BSL 1.1; Apache Kafka KRaft documented as OSI drop-in). | Accepted |
| **ADR-007** | `MLflow 3.19.0` (OTel GenAI `v0.1.0`) + shared `PostgreSQL 17.12` with isolated DBs/roles (`langgraph`, `mlflow`, `ledger`). | Accepted |
| **ADR-008** | Canonical Sigma YAML dual-tested: Wazuh `5.0.0` WCS native Sigma + `pySigma v2.5.0` / `pySigma-backend-opensearch v1.1.0` DSL. | Accepted |
| **ADR-009** | Three synthetic non-exploit scenarios: S1 container escape/secret theft (MVP gap), S2 token replay/lateral movement, S3 log-borne prompt injection vs. Blue. | Accepted |
| **ADR-010** | Autonomy ceiling **AL3** in `range-prod`; **AL4 OFF by default** in `range-dev`, allowlisted reversible actions only. | Accepted |
| **ADR-011** | Three-tier out-of-band kill switch: Tier 1 soft pause (\$27/mo/queue), Tier 2 OPA hard stop (<1 s), Tier 3 host scale-zero script (<10 s). | Accepted |
| **ADR-012** | Auto-rollback max 1×/incident → `MANUAL_REVIEW_REQUIRED`; never auto-rolls back human-approved `enforce` `TracingPolicy`. | Accepted |
| **ADR-013** | Full OWASP Agentic Top 10 (2026) `ASI01`–`ASI10` & MITRE ATLAS mapped to deterministic controls + automated tests. | Accepted |
| **ADR-014** | Importable `contracts/` Pydantic v2 package (`extra="forbid"`, `frozen=True`) + fail-closed Rego v1 gate in `purple-judge/policies/aegis_gate.rego`. | Accepted |
| **ADR-015** | `Vector v0.57.0` VRL normalizes Tetragon, Falco, K8s audit → OCSF `v1.10.0` (`sha2` hex-64) with disk-buffered Redpanda sinks. | Accepted |
