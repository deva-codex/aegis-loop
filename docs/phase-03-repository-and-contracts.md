# AEGIS-LOOP — Phase 3: Repository & Contracts

> **Status:** Complete (files written in `d:\A N T I`; local test execution pending Linux VM / Python 3.12+ & OPA installation)  
> **Date:** 2026-12-31  
> **Ledger:** See [build-ledger.yaml](build-ledger.yaml)

## Deliverables

- Monorepo root: `pyproject.toml`, `Makefile`, `.gitignore`
- Required top-level directories: `red-plane/`, `blue-mesh/`, `ebpf-policies/`, `mcp-servers/`, `purple-judge/`, `cyber-range/`, `infra/`
- Typed contracts (`contracts/`):
  - `ocsf.py`: OCSF `v1.10.0` models (`1001`, `1007`, `2004`, `3002`, `4001`, `6003`) + `ai_operation` profile
  - `incident.py`: `SanitizedTriageDTO` (Invariant 2), `IncidentGraph`, `BudgetState` (max 15 steps, \$0.50/incident, \$27 kill-switch, auto-rollback max 1x)
  - `audit.py`: `AuditEntry`, `PolicyVerdict`, `LedgerCheckpoint`, SHA-256 hash chain (Invariants 6 & 7)
  - `mcp_tools.py`: 14 exact MCP tool Input/Output schemas & `MCP_TOOL_REGISTRY` matching Phase 2 matrix
  - `interfaces.py`: `Protocol` interfaces for `ModelRouter`, `EventBus`, `SIEMStore`, `PolicyEngine`, `Orchestrator`
  - `export_schemas.py`: Deterministic JSON Schema + `manifest.sha256.json` exporter
- OPA `v1.23.3` (Rego v1) gate & tests:
  - `purple-judge/policies/aegis_gate.rego`
  - `purple-judge/policies/aegis_gate_test.rego`
- Test suite: `tests/test_contracts.py`

## Verification Commands (Run on Linux VM or Python 3.12+ + OPA env)

```bash
python3 -m venv .venv && . .venv/bin/activate
make install
make check-phase3
```
