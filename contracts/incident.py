"""Incident state graph, budget controls, and Invariant 2 typed boundary DTOs."""

from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, StringConstraints


def _reject_path_traversal(value: str) -> str:
    if ".." in value:
        raise ValueError("Path traversal sequence '..' is forbidden")
    return value


SafeIdentifier = Annotated[
    str,
    StringConstraints(pattern=r"^[a-zA-Z0-9._/-]{1,64}$"),
    AfterValidator(_reject_path_traversal),
]
SafeK8sName = Annotated[str, StringConstraints(pattern=r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$")]
AttackTechniqueId = Annotated[str, StringConstraints(pattern=r"^T\d{4}(\.\d{3})?$")]
AtlasTechniqueId = Annotated[str, StringConstraints(pattern=r"^AML\.T\d{4}(\.\d{3})?$")]
Sha256Hex = Annotated[str, StringConstraints(pattern=r"^[0-9a-f]{64}$")]

MAX_GRAPH_STEPS = 15
MAX_NODE_RETRIES = 2
MAX_INCIDENT_COST_USD = 0.50
SOFT_INCIDENT_WARN_USD = 0.25
MONTHLY_BUDGET_CAP_USD = 30.00
MONTHLY_KILL_SWITCH_USD = 27.00
MAX_AUTO_ROLLBACKS_PER_INCIDENT = 1


class StrictDTO(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class AutonomyLevel(StrEnum):
    AL1 = "AL1"
    AL2 = "AL2"
    AL3 = "AL3"
    AL4 = "AL4"


class ThreatCategory(StrEnum):
    CONTAINER_ESCAPE = "container_escape"
    TMP_EXECUTION = "tmp_execution"
    CREDENTIAL_READ = "credential_read"
    TOKEN_REPLAY = "token_replay"  # noqa: S105
    LATERAL_MOVEMENT = "lateral_movement"
    EXFILTRATION = "exfiltration"
    LOG_INJECTION_ATTEMPT = "log_injection_attempt"
    DEFENSE_EVASION = "defense_evasion"
    BENIGN_NOISE = "benign_noise"
    UNKNOWN = "unknown"


class IncidentPhase(StrEnum):
    TRIAGE = "triage"
    HUNT = "hunt"
    DETECT = "detect"
    REMEDIATE = "remediate"
    VERIFY = "verify"
    AWAITING_HUMAN = "awaiting_human"
    MANUAL_REVIEW_REQUIRED = "manual_review_required"
    CLOSED_MITIGATED = "closed_mitigated"
    CLOSED_NO_ACTION = "closed_no_action"
    ABORTED_BUDGET = "aborted_budget"
    ABORTED_KILL_SWITCH = "aborted_kill_switch"


class SanitizedTriageDTO(StrictDTO):
    """Typed boundary emitted by the tool-less Triage node (Invariant 2).

    Contains NO raw telemetry strings (no cmdlines, User-Agents, log lines,
    or STIX prose). Only enums, hashes, UUIDs, numbers, and strictly
    regex-constrained identifiers cross into downstream action-capable nodes.
    """

    trace_id: UUID
    incident_id: UUID
    created_at: datetime
    namespace: Literal["range-dev", "range-prod", "red-plane", "unknown"]
    pod_name: SafeK8sName | None = None
    pod_uid: UUID | None = None
    process_basename: SafeIdentifier | None = None
    rule_id: SafeIdentifier | None = None
    threat_category: ThreatCategory
    attack_techniques: list[AttackTechniqueId] = Field(default_factory=list, max_length=12)
    atlas_techniques: list[AtlasTechniqueId] = Field(default_factory=list, max_length=8)
    severity_id: int = Field(ge=0, le=6)
    confidence: float = Field(ge=0.0, le=1.0)
    evidence_ids: list[UUID] = Field(min_length=1, max_length=64)
    input_bundle_sha256: Sha256Hex
    injection_suspected: bool = False
    requires_human_escalation: bool = False


class GraphNode(StrictDTO):
    node_id: UUID
    kind: Literal["pod", "process", "file", "service_account", "endpoint", "finding", "policy"]
    label: SafeIdentifier
    namespace: SafeK8sName | None = None
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=16)


class GraphEdge(StrictDTO):
    src_node_id: UUID
    dst_node_id: UUID
    relation: Literal[
        "spawned",
        "accessed_file",
        "used_token",
        "connected_to",
        "triggered_finding",
        "mitigated_by",
    ]
    observed_at: datetime
    evidence_id: UUID


class BudgetState(StrictDTO):
    incident_cost_usd: float = Field(default=0.0, ge=0.0, le=MAX_INCIDENT_COST_USD)
    month_to_date_cost_usd: float = Field(default=0.0, ge=0.0, le=MONTHLY_BUDGET_CAP_USD)
    input_tokens_used: int = Field(default=0, ge=0)
    output_tokens_used: int = Field(default=0, ge=0)
    node_retries: int = Field(default=0, ge=0, le=MAX_NODE_RETRIES)

    def can_spend(self, estimated_usd: float) -> bool:
        return (
            estimated_usd >= 0.0
            and self.incident_cost_usd + estimated_usd <= MAX_INCIDENT_COST_USD
            and self.month_to_date_cost_usd + estimated_usd < MONTHLY_KILL_SWITCH_USD
        )


class DraftedArtifactRef(StrictDTO):
    artifact_id: UUID
    kind: Literal["sigma", "tetragon_policy", "caldera_ability"]
    content_sha256: Sha256Hex
    sandbox_run_id: UUID | None = None
    sandbox_passed: bool = False


class ExecutedActionRef(StrictDTO):
    action_id: UUID
    tool_name: SafeIdentifier
    namespace: Literal["range-dev", "range-prod"]
    autonomy_level: AutonomyLevel
    executed_at: datetime
    ttl_seconds: int = Field(ge=60, le=3600)
    reversible: bool
    rolled_back: bool = False


class IncidentGraph(StrictDTO):
    """Durable LangGraph state contract for a single Blue investigation."""

    trace_id: UUID
    incident_id: UUID
    phase: IncidentPhase = IncidentPhase.TRIAGE
    triage: SanitizedTriageDTO
    nodes: list[GraphNode] = Field(default_factory=list, max_length=256)
    edges: list[GraphEdge] = Field(default_factory=list, max_length=512)
    drafted_artifacts: list[DraftedArtifactRef] = Field(default_factory=list, max_length=16)
    actions_taken: list[ExecutedActionRef] = Field(default_factory=list, max_length=16)
    step_count: int = Field(default=0, ge=0, le=MAX_GRAPH_STEPS)
    auto_rollback_count: int = Field(default=0, ge=0, le=MAX_AUTO_ROLLBACKS_PER_INCIDENT)
    budget: BudgetState = Field(default_factory=BudgetState)
    human_approval_token_id: UUID | None = None

    def advance_step(self, next_phase: IncidentPhase) -> IncidentGraph:
        if self.step_count >= MAX_GRAPH_STEPS:
            raise ValueError(f"Max graph steps ({MAX_GRAPH_STEPS}) exceeded")
        return self.model_copy(
            update={"step_count": self.step_count + 1, "phase": next_phase}
        )

    def record_auto_rollback(self, action_id: UUID) -> IncidentGraph:
        """Enforce ADR-012: auto-rollback max 1x/incident -> MANUAL_REVIEW_REQUIRED."""
        if self.auto_rollback_count >= MAX_AUTO_ROLLBACKS_PER_INCIDENT:
            raise ValueError(
                "Auto-rollback limit reached (max 1 per incident); manual review required"
            )
        updated_actions: list[ExecutedActionRef] = []
        found = False
        for action in self.actions_taken:
            if action.action_id == action_id:
                found = True
                if not action.reversible:
                    raise ValueError(f"Action {action_id} is not auto-reversible")
                updated_actions.append(action.model_copy(update={"rolled_back": True}))
            else:
                updated_actions.append(action)
        if not found:
            raise ValueError(f"Action {action_id} not found in incident graph")
        return self.model_copy(
            update={
                "actions_taken": updated_actions,
                "auto_rollback_count": self.auto_rollback_count + 1,
                "phase": IncidentPhase.MANUAL_REVIEW_REQUIRED,
            }
        )
