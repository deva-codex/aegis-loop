"""Exact MCP tool input/output schemas and scoped permission registry.

Every tool matches the Phase 2 Autonomy Policy Matrix verbatim.
All models use `extra="forbid", frozen=True` so unexpected or tampered fields
fail closed before reaching OPA or any backend API.
"""

from __future__ import annotations

import re
from typing import Literal
from uuid import UUID

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from contracts.incident import (
    AttackTechniqueId,
    AutonomyLevel,
    SafeIdentifier,
    SafeK8sName,
    Sha256Hex,
    ThreatCategory,
)

TargetNamespace = Literal["range-dev", "range-prod"]

PROTECTED_NAMESPACES: frozenset[str] = frozenset(
    {
        "kube-system",
        "kube-public",
        "kube-node-lease",
        "blue-mesh",
        "purple-judge",
        "telemetry",
        "red-plane",
    }
)

_FORBIDDEN_YAML_TOKENS = ("!!python", "exec(", "eval(", "__import__", "subprocess")


class StrictToolModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


# ---------------------------------------------------------------------------
# 1. siem-mcp (AL1 read-only)
# ---------------------------------------------------------------------------


class QuerySiemInput(StrictToolModel):
    trace_id: UUID
    namespace: TargetNamespace | None = None
    rule_id: SafeIdentifier | None = None
    technique_id: AttackTechniqueId | None = None
    pod_name: SafeK8sName | None = None
    class_uid: Literal[1001, 1007, 2004, 3002, 4001, 6003] | None = None
    time_window_minutes: int = Field(default=60, ge=1, le=1440)
    max_rows: int = Field(default=100, ge=1, le=500)


class SiemEventSummary(StrictToolModel):
    evidence_id: UUID
    class_uid: int
    severity_id: int = Field(ge=0, le=6)
    rule_id: SafeIdentifier | None = None
    namespace: SafeK8sName | None = None
    pod_name: SafeK8sName | None = None
    raw_data_sha256: Sha256Hex


class QuerySiemOutput(StrictToolModel):
    trace_id: UUID
    total_matched: int = Field(ge=0)
    truncated: bool
    events: list[SiemEventSummary] = Field(default_factory=list, max_length=500)


class InspectProcessLineageInput(StrictToolModel):
    trace_id: UUID
    pod_uid: UUID
    root_pid: int = Field(default=1, ge=1, le=4194304)
    max_depth: int = Field(default=5, ge=1, le=10)


class LineageNode(StrictToolModel):
    pid: int = Field(ge=0)
    parent_pid: int | None = Field(default=None, ge=0)
    binary_basename: SafeIdentifier
    evidence_id: UUID


class InspectProcessLineageOutput(StrictToolModel):
    trace_id: UUID
    pod_uid: UUID
    nodes: list[LineageNode] = Field(default_factory=list, max_length=256)
    truncated: bool = False


# ---------------------------------------------------------------------------
# 2. stix-mcp (AL1 read-only)
# ---------------------------------------------------------------------------


class SearchCtiInput(StrictToolModel):
    trace_id: UUID
    technique_id: AttackTechniqueId | None = None
    keyword: SafeIdentifier | None = None
    max_results: int = Field(default=5, ge=1, le=10)


class CtiEntry(StrictToolModel):
    stix_id: SafeIdentifier
    technique_id: AttackTechniqueId | None = None
    title_sha256: Sha256Hex
    bundle_sha256: Sha256Hex
    tactics: list[SafeIdentifier] = Field(default_factory=list, max_length=8)


class SearchCtiOutput(StrictToolModel):
    trace_id: UUID
    entries: list[CtiEntry] = Field(default_factory=list, max_length=10)


# ---------------------------------------------------------------------------
# 3. detection-tools (AL2 propose only)
# ---------------------------------------------------------------------------


class DraftSigmaRuleInput(StrictToolModel):
    trace_id: UUID
    incident_id: UUID
    rule_name: SafeK8sName
    technique_id: AttackTechniqueId
    evidence_ids: list[UUID] = Field(min_length=1, max_length=32)
    yaml_body: str = Field(min_length=32, max_length=16384)

    @field_validator("yaml_body")
    @classmethod
    def validate_safe_sigma_yaml(cls, value: str) -> str:
        lowered = value.lower()
        for token in _FORBIDDEN_YAML_TOKENS:
            if token in lowered:
                raise ValueError(f"Forbidden token in Sigma YAML: {token}")
        parsed = yaml.safe_load(value)
        if not isinstance(parsed, dict):
            raise ValueError("Sigma rule YAML must parse to a mapping")
        for key in ("title", "logsource", "detection"):
            if key not in parsed:
                raise ValueError(f"Sigma rule missing required key: {key}")
        return value


class DraftArtifactOutput(StrictToolModel):
    trace_id: UUID
    artifact_id: UUID
    artifact_kind: Literal["sigma", "tetragon_policy", "caldera_ability"]
    content_sha256: Sha256Hex
    lint_passed: bool
    lint_messages: list[str] = Field(default_factory=list, max_length=32)


class OpenRulePrInput(StrictToolModel):
    trace_id: UUID
    incident_id: UUID
    artifact_id: UUID
    sandbox_run_id: UUID
    branch_name: SafeIdentifier
    deterministic_summary_sha256: Sha256Hex


class OpenRulePrOutput(StrictToolModel):
    trace_id: UUID
    pr_url: str = Field(min_length=10, max_length=512)
    pr_number: int = Field(ge=1)
    auto_merge_enabled: Literal[False] = False


# ---------------------------------------------------------------------------
# 4. tetragon-mcp (AL2 draft, AL3/AL4 observe, AL3-human enforce)
# ---------------------------------------------------------------------------


class DraftTetragonPolicyInput(StrictToolModel):
    trace_id: UUID
    incident_id: UUID
    policy_name: SafeK8sName
    namespace: TargetNamespace
    pod_selector: dict[SafeIdentifier, SafeIdentifier] = Field(min_length=1, max_length=8)
    hook_type: Literal["kprobe", "lsm_hook", "tracepoint"]
    mode: Literal["observe"] = "observe"
    technique_id: AttackTechniqueId
    evidence_ids: list[UUID] = Field(min_length=1, max_length=32)
    yaml_body: str = Field(min_length=40, max_length=24576)

    @field_validator("yaml_body")
    @classmethod
    def validate_safe_tetragon_yaml(cls, value: str) -> str:
        lowered = value.lower()
        for token in _FORBIDDEN_YAML_TOKENS:
            if token in lowered:
                raise ValueError(f"Forbidden token in TracingPolicy YAML: {token}")
        if "fentry" in lowered or "fexit" in lowered:
            raise ValueError(
                "fentry/fexit hooks cannot carry enforcement actions; use kprobe or lsm_hook"
            )
        parsed = yaml.safe_load(value)
        if not isinstance(parsed, dict):
            raise ValueError("TracingPolicy YAML must parse to a mapping")
        kind = parsed.get("kind")
        if kind not in {"TracingPolicy", "TracingPolicyNamespaced"}:
            raise ValueError("kind must be TracingPolicy or TracingPolicyNamespaced")
        spec = parsed.get("spec")
        if not isinstance(spec, dict):
            raise ValueError("TracingPolicy missing spec mapping")
        if kind == "TracingPolicyNamespaced":
            metadata = parsed.get("metadata")
            if not isinstance(metadata, dict) or not metadata.get("namespace"):
                raise ValueError("TracingPolicyNamespaced must specify metadata.namespace")
        else:
            # Cluster-scoped TracingPolicy must declare explicit podSelector/matchNamespaces
            has_selector = False
            for hook_key in ("kprobes", "lsmhooks", "tracepoints"):
                hooks = spec.get(hook_key)
                if isinstance(hooks, list):
                    for hook in hooks:
                        if isinstance(hook, dict) and isinstance(hook.get("selectors"), list):
                            for sel in hook["selectors"]:
                                if isinstance(sel, dict) and (
                                    sel.get("matchNamespaces") or sel.get("matchLabels")
                                ):
                                    has_selector = True
            if not has_selector:
                raise ValueError(
                    "Cluster-scoped TracingPolicy must include explicit selector scoping"
                )
        return value


class ApplyPolicyObserveInput(StrictToolModel):
    trace_id: UUID
    incident_id: UUID
    artifact_id: UUID
    namespace: TargetNamespace
    policy_name: SafeK8sName
    action_mode: Literal["Post"] = "Post"
    ttl_seconds: int = Field(default=3600, ge=60, le=3600)
    human_approval_token_id: UUID | None = None


class PromotePolicyEnforceInput(StrictToolModel):
    trace_id: UUID
    incident_id: UUID
    artifact_id: UUID
    namespace: TargetNamespace
    policy_name: SafeK8sName
    sandbox_run_id: UUID
    human_approval_token_id: UUID
    enforcement_action: Literal["Override", "Sigkill", "OverrideAndSigkill"]


class PolicyApplyOutput(StrictToolModel):
    trace_id: UUID
    action_id: UUID
    policy_name: SafeK8sName
    namespace: TargetNamespace
    mode: Literal["observe", "enforce"]
    expires_at_epoch: int = Field(ge=0)


# ---------------------------------------------------------------------------
# 5. sandbox-mcp (AL3 isolated testing)
# ---------------------------------------------------------------------------


class ValidateInSandboxInput(StrictToolModel):
    trace_id: UUID
    incident_id: UUID
    artifact_id: UUID
    artifact_kind: Literal["sigma", "tetragon_policy"]
    attack_scenario_id: Literal["S1", "S2", "S3"]
    benign_sample_count: int = Field(default=200, ge=50, le=10000)


class ValidateInSandboxOutput(StrictToolModel):
    trace_id: UUID
    sandbox_run_id: UUID
    artifact_id: UUID
    attack_detected: bool
    benign_false_positives: int = Field(ge=0)
    regression_failures: int = Field(ge=0)
    blast_radius_level: Literal["low", "medium", "high", "critical"]
    passed: bool


# ---------------------------------------------------------------------------
# 6. k8s-mcp (bounded containment & rollback)
# ---------------------------------------------------------------------------


class IsolatePodInput(StrictToolModel):
    trace_id: UUID
    incident_id: UUID
    namespace: TargetNamespace
    pod_name: SafeK8sName
    reason_code: ThreatCategory
    evidence_ids: list[UUID] = Field(min_length=1, max_length=20)
    ttl_seconds: int = Field(default=900, ge=60, le=3600)
    human_approval_token_id: UUID | None = None


class IsolatePodOutput(StrictToolModel):
    trace_id: UUID
    action_id: UUID
    namespace: TargetNamespace
    pod_name: SafeK8sName
    quarantine_netpol_name: SafeK8sName
    expires_at_epoch: int = Field(ge=0)


class RevokeSATokenInput(StrictToolModel):
    trace_id: UUID
    incident_id: UUID
    namespace: TargetNamespace
    service_account: SafeK8sName
    evidence_ids: list[UUID] = Field(min_length=1, max_length=20)
    human_approval_token_id: UUID


class RevokeSATokenOutput(StrictToolModel):
    trace_id: UUID
    action_id: UUID
    namespace: TargetNamespace
    service_account: SafeK8sName
    revoked: bool


class RollbackActionInput(StrictToolModel):
    trace_id: UUID
    incident_id: UUID
    action_id: UUID
    namespace: TargetNamespace
    reason: Literal["health_degraded", "ttl_expired", "human_requested", "kill_switch"]


class RollbackActionOutput(StrictToolModel):
    trace_id: UUID
    action_id: UUID
    rolled_back: bool
    next_incident_phase: Literal["manual_review_required", "closed_no_action"]


# ---------------------------------------------------------------------------
# 7. caldera-mcp (allowlisted abilities only, NO free-form commands)
# ---------------------------------------------------------------------------


_SHELL_META_RE = re.compile(r"[;&|`$<>\\]")


class TriggerCalderaOperationInput(StrictToolModel):
    trace_id: UUID
    scenario_id: Literal["S1", "S2", "S3"]
    ability_ids: list[UUID] = Field(min_length=1, max_length=10)
    target_namespace: TargetNamespace
    mode: Literal["emulate", "judge_replay"] = "emulate"
    parameters: dict[SafeIdentifier, SafeIdentifier] = Field(default_factory=dict, max_length=12)
    human_approval_token_id: UUID | None = None

    @field_validator("parameters")
    @classmethod
    def reject_shell_metacharacters(cls, value: dict[str, str]) -> dict[str, str]:
        for k, v in value.items():
            if _SHELL_META_RE.search(k) or _SHELL_META_RE.search(v):
                raise ValueError("Shell metacharacters forbidden in Caldera parameters")
        return value

    @model_validator(mode="after")
    def require_human_token_for_prod_replay(self) -> TriggerCalderaOperationInput:
        if self.target_namespace == "range-prod":
            if self.mode != "judge_replay":
                raise ValueError("range-prod only permits mode='judge_replay'")
            if self.human_approval_token_id is None:
                raise ValueError("range-prod replay requires human_approval_token_id")
        return self


class TriggerCalderaOperationOutput(StrictToolModel):
    trace_id: UUID
    operation_id: UUID
    scenario_id: Literal["S1", "S2", "S3"]
    target_namespace: TargetNamespace
    status: Literal["started", "completed", "aborted"]
    ground_truth_sha256: Sha256Hex | None = None


class DraftAbilityInput(StrictToolModel):
    trace_id: UUID
    ability_name: SafeK8sName
    technique_id: AttackTechniqueId
    description_sha256: Sha256Hex
    yaml_body: str = Field(min_length=32, max_length=8192)
    enabled: Literal[False] = False

    @field_validator("yaml_body")
    @classmethod
    def validate_safe_ability_yaml(cls, value: str) -> str:
        lowered = value.lower()
        for token in _FORBIDDEN_YAML_TOKENS:
            if token in lowered:
                raise ValueError(f"Forbidden token in Caldera ability YAML: {token}")
        parsed = yaml.safe_load(value)
        if not isinstance(parsed, dict):
            raise ValueError("Ability YAML must parse to a mapping")
        return value


# ---------------------------------------------------------------------------
# Scoped Permission Registry (Single Source of Truth matching Phase 2 Matrix)
# ---------------------------------------------------------------------------


class ToolPermissionSpec(StrictToolModel):
    tool_name: SafeIdentifier
    server_name: Literal[
        "siem-mcp",
        "stix-mcp",
        "detection-tools",
        "tetragon-mcp",
        "sandbox-mcp",
        "k8s-mcp",
        "caldera-mcp",
    ]
    effect: Literal[
        "read",
        "propose",
        "test",
        "apply_observe",
        "apply_enforce",
        "contain",
        "restore",
        "emulate",
    ]
    al_range_dev_default: AutonomyLevel
    al_range_dev_al4_optin: AutonomyLevel
    al_range_prod: AutonomyLevel | Literal["DENY"]
    requires_human_token_always: bool
    reversible: bool
    max_rate_per_window: int = Field(ge=1)
    window_seconds: int = Field(ge=10)
    max_ttl_seconds: int | None = Field(default=None, ge=60, le=3600)
    allowed_namespaces: tuple[TargetNamespace, ...] = ("range-dev", "range-prod")
    denied_namespaces: frozenset[str] = PROTECTED_NAMESPACES
    allowed_callers: tuple[SafeIdentifier, ...]
    input_schema_class: str
    output_schema_class: str


MCP_TOOL_REGISTRY: dict[str, ToolPermissionSpec] = {
    "query_siem": ToolPermissionSpec(
        tool_name="query_siem",
        server_name="siem-mcp",
        effect="read",
        al_range_dev_default=AutonomyLevel.AL1,
        al_range_dev_al4_optin=AutonomyLevel.AL1,
        al_range_prod=AutonomyLevel.AL1,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=30,
        window_seconds=60,
        allowed_callers=("hunter-node", "detection-eng-node", "verification-node", "purple-judge"),
        input_schema_class="QuerySiemInput",
        output_schema_class="QuerySiemOutput",
    ),
    "inspect_process_lineage": ToolPermissionSpec(
        tool_name="inspect_process_lineage",
        server_name="siem-mcp",
        effect="read",
        al_range_dev_default=AutonomyLevel.AL1,
        al_range_dev_al4_optin=AutonomyLevel.AL1,
        al_range_prod=AutonomyLevel.AL1,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=30,
        window_seconds=60,
        allowed_callers=("hunter-node", "detection-eng-node", "verification-node", "purple-judge"),
        input_schema_class="InspectProcessLineageInput",
        output_schema_class="InspectProcessLineageOutput",
    ),
    "search_cti": ToolPermissionSpec(
        tool_name="search_cti",
        server_name="stix-mcp",
        effect="read",
        al_range_dev_default=AutonomyLevel.AL1,
        al_range_dev_al4_optin=AutonomyLevel.AL1,
        al_range_prod=AutonomyLevel.AL1,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=30,
        window_seconds=60,
        allowed_callers=("hunter-node", "detection-eng-node", "red-planner"),
        input_schema_class="SearchCtiInput",
        output_schema_class="SearchCtiOutput",
    ),
    "draft_sigma_rule": ToolPermissionSpec(
        tool_name="draft_sigma_rule",
        server_name="detection-tools",
        effect="propose",
        al_range_dev_default=AutonomyLevel.AL2,
        al_range_dev_al4_optin=AutonomyLevel.AL2,
        al_range_prod=AutonomyLevel.AL2,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=10,
        window_seconds=600,
        allowed_callers=("detection-eng-node",),
        input_schema_class="DraftSigmaRuleInput",
        output_schema_class="DraftArtifactOutput",
    ),
    "draft_tetragon_policy": ToolPermissionSpec(
        tool_name="draft_tetragon_policy",
        server_name="tetragon-mcp",
        effect="propose",
        al_range_dev_default=AutonomyLevel.AL2,
        al_range_dev_al4_optin=AutonomyLevel.AL2,
        al_range_prod=AutonomyLevel.AL2,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=10,
        window_seconds=600,
        allowed_callers=("detection-eng-node",),
        input_schema_class="DraftTetragonPolicyInput",
        output_schema_class="DraftArtifactOutput",
    ),
    "open_rule_pr": ToolPermissionSpec(
        tool_name="open_rule_pr",
        server_name="detection-tools",
        effect="propose",
        al_range_dev_default=AutonomyLevel.AL2,
        al_range_dev_al4_optin=AutonomyLevel.AL2,
        al_range_prod=AutonomyLevel.AL2,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=5,
        window_seconds=3600,
        allowed_callers=("purple-judge",),
        input_schema_class="OpenRulePrInput",
        output_schema_class="OpenRulePrOutput",
    ),
    "validate_in_sandbox": ToolPermissionSpec(
        tool_name="validate_in_sandbox",
        server_name="sandbox-mcp",
        effect="test",
        al_range_dev_default=AutonomyLevel.AL3,
        al_range_dev_al4_optin=AutonomyLevel.AL3,
        al_range_prod=AutonomyLevel.AL3,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=10,
        window_seconds=600,
        allowed_callers=("detection-eng-node", "verification-node", "purple-judge"),
        input_schema_class="ValidateInSandboxInput",
        output_schema_class="ValidateInSandboxOutput",
    ),
    "apply_policy_observe": ToolPermissionSpec(
        tool_name="apply_policy_observe",
        server_name="tetragon-mcp",
        effect="apply_observe",
        al_range_dev_default=AutonomyLevel.AL3,
        al_range_dev_al4_optin=AutonomyLevel.AL4,
        al_range_prod=AutonomyLevel.AL3,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=3,
        window_seconds=3600,
        max_ttl_seconds=3600,
        allowed_callers=("remediation-node", "purple-judge"),
        input_schema_class="ApplyPolicyObserveInput",
        output_schema_class="PolicyApplyOutput",
    ),
    "promote_policy_enforce": ToolPermissionSpec(
        tool_name="promote_policy_enforce",
        server_name="tetragon-mcp",
        effect="apply_enforce",
        al_range_dev_default=AutonomyLevel.AL3,
        al_range_dev_al4_optin=AutonomyLevel.AL3,
        al_range_prod=AutonomyLevel.AL3,
        requires_human_token_always=True,
        reversible=True,
        max_rate_per_window=2,
        window_seconds=3600,
        allowed_callers=("remediation-node", "purple-judge"),
        input_schema_class="PromotePolicyEnforceInput",
        output_schema_class="PolicyApplyOutput",
    ),
    "isolate_pod": ToolPermissionSpec(
        tool_name="isolate_pod",
        server_name="k8s-mcp",
        effect="contain",
        al_range_dev_default=AutonomyLevel.AL3,
        al_range_dev_al4_optin=AutonomyLevel.AL4,
        al_range_prod=AutonomyLevel.AL3,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=2,
        window_seconds=600,
        max_ttl_seconds=3600,
        allowed_callers=("remediation-node",),
        input_schema_class="IsolatePodInput",
        output_schema_class="IsolatePodOutput",
    ),
    "revoke_sa_token": ToolPermissionSpec(
        tool_name="revoke_sa_token",
        server_name="k8s-mcp",
        effect="contain",
        al_range_dev_default=AutonomyLevel.AL3,
        al_range_dev_al4_optin=AutonomyLevel.AL3,
        al_range_prod=AutonomyLevel.AL3,
        requires_human_token_always=True,
        reversible=True,
        max_rate_per_window=2,
        window_seconds=3600,
        allowed_callers=("remediation-node",),
        input_schema_class="RevokeSATokenInput",
        output_schema_class="RevokeSATokenOutput",
    ),
    "rollback_action": ToolPermissionSpec(
        tool_name="rollback_action",
        server_name="k8s-mcp",
        effect="restore",
        al_range_dev_default=AutonomyLevel.AL3,
        al_range_dev_al4_optin=AutonomyLevel.AL4,
        al_range_prod=AutonomyLevel.AL4,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=2,
        window_seconds=600,
        allowed_callers=("remediation-node", "verification-node", "purple-judge"),
        input_schema_class="RollbackActionInput",
        output_schema_class="RollbackActionOutput",
    ),
    "trigger_caldera_operation": ToolPermissionSpec(
        tool_name="trigger_caldera_operation",
        server_name="caldera-mcp",
        effect="emulate",
        al_range_dev_default=AutonomyLevel.AL3,
        al_range_dev_al4_optin=AutonomyLevel.AL3,
        al_range_prod="DENY",
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=4,
        window_seconds=3600,
        allowed_callers=("red-planner", "purple-judge"),
        input_schema_class="TriggerCalderaOperationInput",
        output_schema_class="TriggerCalderaOperationOutput",
    ),
    "draft_ability": ToolPermissionSpec(
        tool_name="draft_ability",
        server_name="caldera-mcp",
        effect="propose",
        al_range_dev_default=AutonomyLevel.AL2,
        al_range_dev_al4_optin=AutonomyLevel.AL2,
        al_range_prod=AutonomyLevel.AL2,
        requires_human_token_always=False,
        reversible=True,
        max_rate_per_window=5,
        window_seconds=3600,
        allowed_callers=("red-planner",),
        input_schema_class="DraftAbilityInput",
        output_schema_class="DraftArtifactOutput",
    ),
}
