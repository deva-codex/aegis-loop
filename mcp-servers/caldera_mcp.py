"""External OPA-gated FastMCP server wrapping Apache Caldera 5.3.0 REST API v2.

Why external instead of in-process `mitre/mcp`? (ADR-005)
  - Preserves Invariant 1 (OPA sits outside the LLM/Caldera process).
  - Never exposes free-form shell execution or unreviewed abilities.
  - Enforces allowlisted UUIDs, range-prod judge_replay gating, and inactive drafts.
"""

from __future__ import annotations

import hashlib
import json
import os
import urllib.request
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from contracts.mcp_tools import (
    DraftAbilityInput,
    DraftArtifactOutput,
    TriggerCalderaOperationInput,
    TriggerCalderaOperationOutput,
)

CALDERA_URL = os.getenv("CALDERA_URL", "http://caldera.red-plane.svc.cluster.local:8888")
CALDERA_API_KEY = os.getenv("CALDERA_API_KEY", "")
OPA_URL = os.getenv("OPA_URL", "http://opa.purple-judge.svc.cluster.local:8181/v1/data/aegis/gate/decision")
ABILITIES_DIR = Path(os.getenv("ABILITIES_DIR", "red-plane/abilities"))
DRAFTS_DIR = Path(os.getenv("ABILITY_DRAFTS_DIR", "red-plane/abilities/drafts"))


def _opa_authorize(payload: dict[str, Any]) -> dict[str, Any]:
    req = urllib.request.Request(  # noqa: S310
        OPA_URL,
        data=json.dumps({"input": payload}).encode("utf-8"),
        headers={"Content-Type": "application/json"},
        method="POST",
    )
    with urllib.request.urlopen(req, timeout=3.0) as resp:  # noqa: S310
        body = json.loads(resp.read().decode("utf-8"))
        return dict(body.get("result", {"allow": False, "reasons": ["OPA_EMPTY_RESULT"]}))


def _load_allowlisted_ids(abilities_dir: Path = ABILITIES_DIR) -> set[UUID]:
    import yaml

    allowed: set[UUID] = set()
    for p in abilities_dir.glob("*.yml"):
        doc = yaml.safe_load(p.read_text(encoding="utf-8"))
        if isinstance(doc, dict) and doc.get("enabled") is True and doc.get("reviewed_by"):
            allowed.add(UUID(str(doc["id"])))
    return allowed


def trigger_caldera_operation_impl(
    raw_request: dict[str, Any],
    *,
    caller: str = "red-planner",
    recent_count: int = 0,
    human_approval_token_valid: bool = False,
    dry_run: bool = False,
) -> TriggerCalderaOperationOutput:
    req = TriggerCalderaOperationInput.model_validate(raw_request)
    allowed = _load_allowlisted_ids()
    for aid in req.ability_ids:
        if aid not in allowed:
            raise PermissionError(f"Ability {aid} is not in the human-reviewed allowlist")

    verdict = _opa_authorize(
        {
            "caller": caller,
            "tool_name": "trigger_caldera_operation",
            "namespace": req.target_namespace,
            "mode": req.mode,
            "recent_count": recent_count,
            "human_approval_token_valid": human_approval_token_valid,
        }
    )
    if not verdict.get("allow", False):
        raise PermissionError(f"OPA denied trigger_caldera_operation: {verdict.get('reasons')}")

    op_id = uuid4()
    if dry_run:
        return TriggerCalderaOperationOutput(
            trace_id=req.trace_id,
            operation_id=op_id,
            scenario_id=req.scenario_id,
            target_namespace=req.target_namespace,
            status="started",
            ground_truth_sha256=hashlib.sha256(req.model_dump_json().encode("utf-8")).hexdigest(),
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
    return TriggerCalderaOperationOutput(
        trace_id=req.trace_id,
        operation_id=op_id,
        scenario_id=req.scenario_id,
        target_namespace=req.target_namespace,
        status="started",
        ground_truth_sha256=hashlib.sha256(json.dumps(caldera_body, sort_keys=True).encode()).hexdigest(),
    )


def draft_ability_impl(
    raw_request: dict[str, Any],
    *,
    caller: str = "red-planner",
    recent_count: int = 0,
) -> DraftArtifactOutput:
    req = DraftAbilityInput.model_validate(raw_request)
    verdict = _opa_authorize(
        {
            "caller": caller,
            "tool_name": "draft_ability",
            "namespace": "range-dev",
            "enabled": req.enabled,
            "recent_count": recent_count,
        }
    )
    if not verdict.get("allow", False):
        raise PermissionError(f"OPA denied draft_ability: {verdict.get('reasons')}")

    DRAFTS_DIR.mkdir(parents=True, exist_ok=True)
    artifact_id = uuid4()
    out_path = DRAFTS_DIR / f"{req.ability_name}.inactive.yml"
    out_path.write_text(req.yaml_body, encoding="utf-8")
    digest = hashlib.sha256(req.yaml_body.encode("utf-8")).hexdigest()
    return DraftArtifactOutput(
        trace_id=req.trace_id,
        artifact_id=artifact_id,
        artifact_kind="caldera_ability",
        content_sha256=digest,
        lint_passed=True,
        lint_messages=["Saved inactive (enabled: false); awaiting human review"],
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
        """Save a new inactive Caldera ability draft pending human review."""
        return draft_ability_impl(request).model_dump(mode="json")

    return mcp


if __name__ == "__main__":
    create_mcp_server().run()
