"""Bounded containment executors, health verification, rollback (ADR-012) & PR patch builder."""

from __future__ import annotations

import difflib
import hashlib
import time
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any
from uuid import UUID, uuid4

from contracts.incident import AutonomyLevel, ExecutedActionRef, IncidentGraph
from contracts.mcp_tools import IsolatePodInput, RevokeSATokenInput, RollbackActionInput


@dataclass(frozen=True)
class ContainmentResult:
    action_ref: ExecutedActionRef
    manifest: dict[str, Any]
    rolled_back: bool = False
    rollback_reason: str | None = None


def build_quarantine_netpol(req: IsolatePodInput) -> dict[str, Any]:
    """Generate a single-pod TTL-labeled quarantine NetworkPolicy manifest."""
    return {
        "apiVersion": "networking.k8s.io/v1",
        "kind": "NetworkPolicy",
        "metadata": {
            "name": f"aegis-quarantine-{req.pod_name[:32]}",
            "namespace": req.namespace,
            "labels": {
                "aegis.loop/managed": "true",
                "aegis.loop/incident-id": str(req.incident_id),
                "aegis.loop/ttl-seconds": str(req.ttl_seconds),
            },
        },
        "spec": {
            "podSelector": {"matchLabels": {"aegis.loop/pod-name": req.pod_name}},
            "policyTypes": ["Ingress", "Egress"],
            "ingress": [],
            "egress": [],
        },
    }


def apply_isolation_with_health_check(
    *,
    graph: IncidentGraph,
    raw_request: dict[str, Any],
    post_error_rate_pct: float,
    opa_allowed: bool,
    autonomy_level: AutonomyLevel = AutonomyLevel.AL3,
) -> tuple[IncidentGraph, ContainmentResult]:
    if not opa_allowed:
        raise PermissionError("OPA denied isolate_pod")
    req = IsolatePodInput.model_validate(raw_request)
    action_id = uuid4()
    action_ref = ExecutedActionRef(
        action_id=action_id,
        tool_name="isolate_pod",
        namespace=req.namespace,
        autonomy_level=autonomy_level,
        executed_at=datetime.now(UTC),
        ttl_seconds=req.ttl_seconds,
        reversible=True,
    )
    updated_graph = graph.model_copy(
        update={"actions_taken": [*graph.actions_taken, action_ref]}
    )
    netpol = build_quarantine_netpol(req)

    # Invariant 5 + ADR-012: Health-degraded auto-rollback max 1x/incident -> MANUAL_REVIEW_REQUIRED
    if post_error_rate_pct > 5.0:
        _ = RollbackActionInput(
            trace_id=req.trace_id,
            incident_id=req.incident_id,
            action_id=action_id,
            namespace=req.namespace,
            reason="health_degraded",
        )
        rolled_graph = updated_graph.record_auto_rollback(action_id)
        return rolled_graph, ContainmentResult(
            action_ref=action_ref.model_copy(update={"rolled_back": True}),
            manifest=netpol,
            rolled_back=True,
            rollback_reason=f"post_error_rate_pct={post_error_rate_pct:.2f} > 5.0",
        )

    return updated_graph, ContainmentResult(action_ref=action_ref, manifest=netpol)


def build_sa_token_revocation(
    *,
    raw_request: dict[str, Any],
    opa_allowed: bool,
) -> dict[str, Any]:
    """Always requires AL3 human approval token + OPA allow."""
    if not opa_allowed:
        raise PermissionError("OPA denied revoke_sa_token")
    req = RevokeSATokenInput.model_validate(raw_request)
    return {
        "action": "rotate_service_account_token",
        "namespace": req.namespace,
        "service_account": req.service_account,
        "human_approval_token_id": str(req.human_approval_token_id),
        "timestamp_epoch": int(time.time()),
    }


def build_pr_patch_and_scorecard(
    *,
    file_path: str,
    old_yaml: str,
    new_yaml: str,
    attack_detected: bool,
    benign_false_positives: int,
    regression_failures: int,
    blast_radius_level: str,
) -> dict[str, Any]:
    """Build deterministic anti-ASI09 approval PR body (never relies on agent prose)."""
    diff = "".join(
        difflib.unified_diff(
            old_yaml.splitlines(keepends=True),
            new_yaml.splitlines(keepends=True),
            fromfile=f"a/{file_path}",
            tofile=f"b/{file_path}",
        )
    )
    summary = (
        f"## AEGIS-LOOP Deterministic Rule PR Scorecard\n"
        f"- **Artifact:** `{file_path}`\n"
        f"- **Blast Radius:** `{blast_radius_level.upper()}`\n"
        f"- **Attack Replay Detected:** `{attack_detected}`\n"
        f"- **Benign False Positives:** `{benign_false_positives}`\n"
        f"- **Regression Failures:** `{regression_failures}`\n"
        f"- **Auto-Merge:** `DISABLED (AL3 Human Approval Required)`\n\n"
        f"```diff\n{diff}```\n"
    )
    return {
        "markdown": summary,
        "diff_sha256": hashlib.sha256(diff.encode("utf-8")).hexdigest(),
        "summary_sha256": hashlib.sha256(summary.encode("utf-8")).hexdigest(),
        "auto_merge_enabled": False,
    }
