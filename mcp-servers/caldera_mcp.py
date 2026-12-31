"""External OPA-gated FastMCP server wrapping Apache Caldera 5.3.0 REST API v2.

Hardened against Review Findings #1 and #4:
  - Uses SafeOpaClient (fail-closed structured deny + circuit breaker + metrics).
  - Server-side AtomicRateLimiter owns rate counters (caller CANNOT supply recent_count=0).
  - Allowlist verified by SHA-256 pinned manifest (read-only allowlist.sha256.json),
    NOT by trusting filesystem `enabled: true` flags.
  - Drafts pass strict Caldera schema + static-safety linter before writing inactive YAML.
"""

from __future__ import annotations

import hashlib
import importlib.util
import json
import os
import sys
import urllib.request
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from contracts.audit import PolicyVerdict
from contracts.mcp_tools import (
    DraftAbilityInput,
    DraftArtifactOutput,
    TriggerCalderaOperationInput,
    TriggerCalderaOperationOutput,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
CALDERA_URL = os.getenv("CALDERA_URL", "http://caldera.red-plane.svc.cluster.local:8888")
CALDERA_API_KEY = os.getenv("CALDERA_API_KEY", "")
OPA_URL = os.getenv(
    "OPA_URL",
    "http://opa.purple-judge.svc.cluster.local:8181/v1/data/aegis/gate/decision",
)
ABILITIES_DIR = Path(os.getenv("ABILITIES_DIR", str(REPO_ROOT / "red-plane/abilities")))
ALLOWLIST_MANIFEST = Path(
    os.getenv("ALLOWLIST_MANIFEST", str(REPO_ROOT / "red-plane/abilities/allowlist.sha256.json"))
)
DRAFTS_DIR = Path(os.getenv("ABILITY_DRAFTS_DIR", str(REPO_ROOT / "red-plane/abilities/drafts")))


def _load_mod(rel_path: str, name: str) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_opa_mod = _load_mod("purple-judge/opa_client.py", "aegis_opa_client")
_linter_mod = _load_mod("red-plane/ability_linter.py", "aegis_ability_linter")
_metrics_mod = _load_mod("purple-judge/metrics.py", "aegis_metrics")

_DEFAULT_OPA_CLIENT = _opa_mod.SafeOpaClient(OPA_URL, metrics=_metrics_mod.DEFAULT_METRICS)
_DEFAULT_RATE_LIMITER = _opa_mod.AtomicRateLimiter(
    os.getenv("RATE_LIMIT_DB", ":memory:")
)


def _authorize_via_opa(
    *,
    opa_client: Any,
    rate_limiter: Any,
    caller: str,
    tool_name: str,
    max_rate: int,
    window_seconds: int,
    payload: dict[str, Any],
    trace_id: UUID,
) -> PolicyVerdict:
    bucket_key = f"{caller}:{tool_name}:{payload.get('namespace', 'global')}"
    allowed_rate, observed_count = rate_limiter.check_and_increment(
        bucket_key, max_rate=max_rate, window_seconds=window_seconds
    )
    enriched = {**payload, "caller": caller, "tool_name": tool_name, "recent_count": observed_count}
    verdict: PolicyVerdict = opa_client.authorize(enriched, trace_id=trace_id)
    if not allowed_rate:
        return PolicyVerdict(
            decision="deny",
            policy_version=verdict.policy_version,
            rule_ids=["RATE_LIMIT_EXCEEDED"],
            reasons=["Server-side atomic rate limit exceeded"],
            blast_radius_level=verdict.blast_radius_level,
        )
    return verdict


def trigger_caldera_operation_impl(
    raw_request: dict[str, Any],
    *,
    caller: str = "red-planner",
    human_approval_token_valid: bool = False,
    dry_run: bool = False,
    abilities_dir: Path | None = None,
    manifest_path: Path | None = None,
    opa_client: Any | None = None,
    rate_limiter: Any | None = None,
) -> TriggerCalderaOperationOutput:
    req = TriggerCalderaOperationInput.model_validate(raw_request)
    eff_abilities = abilities_dir or ABILITIES_DIR
    eff_manifest = manifest_path or ALLOWLIST_MANIFEST
    allowed = _linter_mod.load_verified_allowlist(eff_abilities, eff_manifest)
    for aid in req.ability_ids:
        if aid not in allowed:
            raise PermissionError(
                f"Ability {aid} failed SHA-256 allowlist verification or lint check"
            )

    verdict = _authorize_via_opa(
        opa_client=opa_client or _DEFAULT_OPA_CLIENT,
        rate_limiter=rate_limiter or _DEFAULT_RATE_LIMITER,
        caller=caller,
        tool_name="trigger_caldera_operation",
        max_rate=4,
        window_seconds=3600,
        trace_id=req.trace_id,
        payload={
            "namespace": req.target_namespace,
            "mode": req.mode,
            "human_approval_token_valid": human_approval_token_valid,
        },
    )
    if verdict.decision != "allow":
        raise PermissionError(f"OPA denied trigger_caldera_operation: {verdict.reasons}")

    op_id = uuid4()
    if dry_run:
        digest = hashlib.sha256(req.model_dump_json().encode("utf-8")).hexdigest()
        return TriggerCalderaOperationOutput(
            trace_id=req.trace_id,
            operation_id=op_id,
            scenario_id=req.scenario_id,
            target_namespace=req.target_namespace,
            status="started",
            ground_truth_sha256=digest,
        )

    caldera_body = {
        "id": str(op_id),
        "name": f"aegis-{req.scenario_id}-{op_id}",
        "group": req.target_namespace,
        "state": "running",
        "autonomous": 1,
    }
    http_req = urllib.request.Request(  # noqa: S310
        f"{CALDERA_URL}/api/v2/operations",
        data=json.dumps(caldera_body).encode("utf-8"),
        headers={"Content-Type": "application/json", "KEY": CALDERA_API_KEY},
        method="POST",
    )
    with urllib.request.urlopen(http_req, timeout=5.0) as resp:  # noqa: S310
        if resp.status not in (200, 201):
            raise RuntimeError(f"Caldera API returned HTTP {resp.status}")
    gt_hash = hashlib.sha256(json.dumps(caldera_body, sort_keys=True).encode()).hexdigest()
    return TriggerCalderaOperationOutput(
        trace_id=req.trace_id,
        operation_id=op_id,
        scenario_id=req.scenario_id,
        target_namespace=req.target_namespace,
        status="started",
        ground_truth_sha256=gt_hash,
    )


def draft_ability_impl(
    raw_request: dict[str, Any],
    *,
    caller: str = "red-planner",
    drafts_dir: Path | None = None,
    opa_client: Any | None = None,
    rate_limiter: Any | None = None,
) -> DraftArtifactOutput:
    req = DraftAbilityInput.model_validate(raw_request)
    lint = _linter_mod.lint_ability_yaml(req.yaml_body, require_inactive=True)
    if not lint.passed:
        raise ValueError(f"Draft ability rejected by safety linter: {lint.errors}")

    verdict = _authorize_via_opa(
        opa_client=opa_client or _DEFAULT_OPA_CLIENT,
        rate_limiter=rate_limiter or _DEFAULT_RATE_LIMITER,
        caller=caller,
        tool_name="draft_ability",
        max_rate=5,
        window_seconds=3600,
        trace_id=req.trace_id,
        payload={"namespace": "range-dev", "enabled": req.enabled},
    )
    if verdict.decision != "allow":
        raise PermissionError(f"OPA denied draft_ability: {verdict.reasons}")

    target_dir = drafts_dir or DRAFTS_DIR
    target_dir.mkdir(parents=True, exist_ok=True)
    artifact_id = uuid4()
    out_path = target_dir / f"{req.ability_name}.inactive.yml"
    out_path.write_text(req.yaml_body, encoding="utf-8")
    digest = hashlib.sha256(req.yaml_body.encode("utf-8")).hexdigest()
    return DraftArtifactOutput(
        trace_id=req.trace_id,
        artifact_id=artifact_id,
        artifact_kind="caldera_ability",
        content_sha256=digest,
        lint_passed=True,
        lint_messages=["Validated & saved inactive (enabled: false); awaiting human review"],
    )


def create_mcp_server() -> Any:
    """Instantiate FastMCP 4.2.11 server exposing only vetted Caldera operations."""
    from fastmcp import FastMCP

    mcp = FastMCP("caldera-mcp")

    @mcp.tool()
    def trigger_caldera_operation(request: dict[str, Any]) -> dict[str, Any]:
        """Start an allowlisted Caldera emulation or Judge replay (OPA-gated)."""
        return trigger_caldera_operation_impl(request).model_dump(mode="json")

    @mcp.tool()
    def draft_ability(request: dict[str, Any]) -> dict[str, Any]:
        """Lint & save a new inactive Caldera ability draft pending human review."""
        return draft_ability_impl(request).model_dump(mode="json")

    return mcp


if __name__ == "__main__":
    create_mcp_server().run()
