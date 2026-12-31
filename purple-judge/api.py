"""Minimal dashboard & governance API specification (FastAPI-compatible route map)."""

from __future__ import annotations

API_ENDPOINTS: dict[str, dict[str, str]] = {
    "GET /healthz": {
        "auth": "none",
        "purpose": "Liveness/readiness probe for purple-judge service",
    },
    "GET /v1/incidents": {
        "auth": "operator_oidc",
        "purpose": "List correlated incidents, autonomy tier, phase, and cost",
    },
    "GET /v1/traces/{trace_id}": {
        "auth": "operator_oidc",
        "purpose": "Join audit ledger chain + MLflow OTel trace ID + Judge scorecard",
    },
    "GET /v1/scores": {
        "auth": "operator_oidc",
        "purpose": "Time-series MTTD_stream, MTTD_indexer, MTTR, coverage delta, FPR, cost/incident",
    },
    "GET /v1/approvals": {
        "auth": "operator_oidc",
        "purpose": "Pending AL3 human approval requests with deterministic YAML diff & blast-radius badge",
    },
    "POST /v1/approvals/{token_id}/decision": {
        "auth": "operator_mfa",
        "purpose": "Sign approve/reject decision written to immutable audit ledger",
    },
    "POST /v1/kill-switch": {
        "auth": "admin_mtls_out_of_band",
        "purpose": "Tier 2 OPA hard action stop (<1s); NEVER reachable by any agent ServiceAccount",
    },
}
