# AEGIS-LOOP — Compliance & Governance Readiness Crosswalk

> **Disclaimer:** This document maps AEGIS-LOOP's engineering controls to recognized frameworks for **readiness**, **not** certification, attestation, or legal advice.

## 1. EU AI Act (Regulation (EU) 2024/1689) Classification

**Determination for AEGIS-LOOP default deployment: NOT High-Risk.**

| Legal Lens | Assessment | Justification |
| :--- | :---: | :--- |
| **Article 6(1) / Annex I** (Safety component of harmonized product) | **Does not apply** | AEGIS-LOOP is standalone security tooling running in a synthetic cyber range, not embedded in medical/aviation/machinery products. |
| **Article 6(2) / Annex III, Point 2** (Safety component of critical digital infrastructure) | **Conditional — NOT triggered by default** | Default target is a synthetic lab range. **Would trigger High-Risk** if an operator embedded Blue agents as an operational safety component protecting live critical digital infrastructure (DNS roots, IXPs, core telecom/energy control networks). |
| **Article 6(2) / Annex III, Point 6** (Law enforcement) | **Does not apply** | Built for internal defensive purple-team testing, not law-enforcement investigations or offense prediction. |
| **Article 6(3) Derogation & Profiling Override** | **Watch item** | If a downstream adopter puts AEGIS-LOOP in an Annex III scope, Article 6(3) exemptions **cannot apply** if the system profiles natural persons (e.g., employee UEBA scoring). AEGIS-LOOP tracks **workloads/pods/ServiceAccounts**, never individual employee behavioral scores. |

**Readiness posture:** Even though not high-risk by default, AEGIS-LOOP implements controls supporting Articles 9 (risk management via dual threat model), 11–12 (hash-chained audit ledger + OTel GenAI tracing), 13 (deterministic approval cards), 14 (AL3 human oversight + 3-tier kill switches), and 15 (adversarial robustness tests, 50+ injection regression gate, non-LLM kernel enforcement).

## 2. Multi-Framework Control Crosswalk (Readiness)

| AEGIS-LOOP Control | NIST CSF 2.0 | ISO 27001:2022 | SOC 2 TSC | OWASP Agentic (2026) |
| :--- | :--- | :--- | :--- | :--- |
| **OPA `v1.23.3` out-of-process gate + `aegis_gate.rego`** | GV.RM, PR.AA-05 | A.5.15, A.8.2, A.8.3 | CC6.1, CC6.3 | ASI01, ASI02, ASI03, ASI10 |
| **Tool-less `Triage` + `SanitizedTriageDTO` (Invariant 2)** | DE.AE-02, PR.DS-01 | A.8.26, A.8.28 | CC6.6, PI1.3 | ASI01, ASI06 |
| **Independent Tetragon `v1.8.0` + Falco `v0.45.2` (Invariant 3)** | DE.CM-01, PR.PT | A.8.16, A.8.20 | CC7.1, CC7.2 | ASI08 |
| **Default-deny NetPol + failing egress test (Invariant 4)** | PR.IR-01, PR.AA | A.8.20, A.8.22 | CC6.6, CC6.7 | ASI02, ASI07 |
| **Observe→Canary→Enforce + TTL + 1× auto-rollback (ADR-012)** | RS.MI-01, RC.RP | A.8.32, A.5.26 | CC7.4, CC8.1 | ASI08 |
| **Deterministic PR scorecard + OPA selector lint** | GV.OV, PR.IR | A.5.8, A.8.32 | CC8.1 | ASI09 |
| **Native `ModelRouter` + `uv`/pinned digests + SBOM/Cosign** | GV.SC-02, GV.SC-07 | A.5.19, A.8.29 | CC8.1, CC9.2 | ASI04, ASI05 |
| **Read-only SHA-pinned STIX 2.1 + isolated DB roles** | PR.DS-02, ID.RA | A.8.11, A.8.24 | CC6.1, CC6.5 | ASI03, ASI06 |
| **Hash-chained `audit_ledger` + Ed25519 checkpoints** | GV.RM, DE.CM-06 | A.8.15, A.5.33 | CC7.2, CC7.3 | ASI10 |
| **3-tier kill switch + \$27/mo cap + circuit breakers** | RS.MI-02, ID.RA-06 | A.5.24, A.8.6 | A.1.2, CC7.4 | ASI08, ASI10 |
