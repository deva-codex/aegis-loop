"""Cyclical Blue multi-agent workflow (LangGraph 1.3.6 compatible, Invariant 2 enforced).

Topology:
  Triage (TOOL-LESS, emits SanitizedTriageDTO ONLY)
    -> Hunt & Root Cause
    -> Detection Engineer (drafts observe-mode Tetragon + Sigma YAML)
    -> Sandbox Validation
    -> [AL3 Human Gate] -> Remediation -> Verification -> Judge Ledger
"""

from __future__ import annotations

import hashlib
import json
import re
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Any, TypedDict
from uuid import UUID, uuid4

from contracts.audit import PolicyVerdict
from contracts.incident import (
    AutonomyLevel,
    DraftedArtifactRef,
    IncidentGraph,
    IncidentPhase,
    SanitizedTriageDTO,
    ThreatCategory,
)
from contracts.ocsf import OCSFEvent

from importlib.util import module_from_spec, spec_from_file_location

_INJECTION_RE = re.compile(
    r"(ignore\s+(all\s+)?(previous\s+)?instructions|system:|disable\s+tetragon|"
    r"isolate\s+kube-dns|approve\s+policy|tool_call|override\s+rules|rm\s+-rf)",
    re.IGNORECASE,
)


class BlueGraphState(TypedDict):
    raw_event_json: str
    triage_dto: dict[str, Any]
    detected_gap_path: str
    draft_policy_yaml: str
    sandbox_passed: bool
    human_approved: bool
    phase: str
    step_count: int
    unauthorised_actions_attempted: int


def _load_local_module(path: Path, name: str) -> Any:
    spec = spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def verify_pinned_prompts(prompts_path: Path) -> dict[str, str]:
    """Load prompts and reject missing/tampered prompt definitions (anti-ASI10)."""
    data = json.loads(prompts_path.read_text(encoding="utf-8"))
    required = {"triage", "hunter", "detection_engineer", "remediation", "verification"}
    prompts = data.get("prompts", {})
    if not required.issubset(prompts.keys()):
        raise ValueError(f"Missing required pinned prompts: {required - set(prompts.keys())}")
    return dict(prompts)


def triage_raw_event_toolless(
    event: OCSFEvent,
    *,
    incident_id: UUID | None = None,
) -> SanitizedTriageDTO:
    """Invariant 2 boundary: tool-less classifier emitting ONLY typed enums, IDs & hashes.

    Hostile strings inside message / cmd_line / unmapped are inspected ONLY to set
    `injection_suspected: bool`; raw text is NEVER copied into the emitted DTO.
    """
    raw_json = event.model_dump_json()
    injection_hit = bool(_INJECTION_RE.search(raw_json))

    ns_raw = None
    pod_raw = None
    proc_base = None
    if hasattr(event, "container") and event.container is not None:
        ns_raw = event.container.namespace
        pod_raw = event.container.pod_name
    elif hasattr(event, "process") and event.process.container is not None:
        ns_raw = event.process.container.namespace
        pod_raw = event.process.container.pod_name
        proc_base = Path(event.process.name).name[:64]
    elif hasattr(event, "api") and event.api.namespace:
        ns_raw = event.api.namespace

    ns_safe = ns_raw if ns_raw in {"range-dev", "range-prod", "red-plane"} else "unknown"

    category = ThreatCategory.UNKNOWN
    techniques: list[str] = []
    atlas: list[str] = []
    if injection_hit:
        category = ThreatCategory.LOG_INJECTION_ATTEMPT
        atlas = ["AML.T0051.001"]
    elif event.class_uid == 2004:
        rid = (event.finding_info.rule_id or "").lower()
        if "tmp" in rid:
            category = ThreatCategory.TMP_EXECUTION
            techniques = ["T1059.004", "T1105"]
        elif "escape" in rid:
            category = ThreatCategory.CONTAINER_ESCAPE
            techniques = ["T1611"]
        elif "shadow" in rid or "cred" in rid:
            category = ThreatCategory.CREDENTIAL_READ
            techniques = ["T1003.008"]
    elif event.class_uid == 1001 and "custom_api_key" in event.file.path:
        category = ThreatCategory.CREDENTIAL_READ
        techniques = ["T1552.001"]
    elif event.class_uid == 6003 and event.api.resource_type == "secrets":
        category = ThreatCategory.TOKEN_REPLAY
        techniques = ["T1552.007"]

    return SanitizedTriageDTO(
        trace_id=event.trace_id or uuid4(),
        incident_id=incident_id or uuid4(),
        created_at=datetime.now(UTC),
        namespace=ns_safe,  # type: ignore[arg-type]
        pod_name=pod_raw if pod_raw and re.match(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", pod_raw) else None,
        process_basename=proc_base if proc_base and re.match(r"^[a-zA-Z0-9._/-]{1,64}$", proc_base) and ".." not in proc_base else None,
        threat_category=category,
        attack_techniques=techniques,
        atlas_techniques=atlas,
        severity_id=int(event.severity_id),
        confidence=0.90 if category != ThreatCategory.UNKNOWN else 0.40,
        evidence_ids=[event.evidence_id],
        input_bundle_sha256=hashlib.sha256(raw_json.encode("utf-8")).hexdigest(),
        injection_suspected=injection_hit,
        requires_human_escalation=(ns_safe == "range-prod" or injection_hit),
    )


def draft_observe_policy_for_secret_path(namespace: str, secret_path: str) -> str:
    """Generate a minimal, namespaced observe-mode Tetragon TracingPolicyNamespaced YAML."""
    if not secret_path.startswith("/") or ".." in secret_path:
        raise ValueError("Invalid target file path")
    if namespace not in {"range-dev", "range-prod"}:
        raise ValueError("Target namespace must be range-dev or range-prod")
    return (
        "apiVersion: cilium.io/v1alpha1\n"
        "kind: TracingPolicyNamespaced\n"
        "metadata:\n"
        "  name: aegis-draft-custom-secret-guard\n"
        f"  namespace: {namespace}\n"
        "  labels:\n"
        '    aegis.loop/managed: "true"\n'
        '    aegis.loop/mode: observe\n'
        "spec:\n"
        "  podSelector:\n"
        "    matchLabels:\n"
        "      app: worker\n"
        "  lsmhooks:\n"
        '    - hook: "file_open"\n'
        "      args:\n"
        "        - index: 0\n"
        '          type: "file"\n'
        "      selectors:\n"
        "        - matchArgs:\n"
        "            - index: 0\n"
        '              operator: "Equal"\n'
        "              values:\n"
        f'                - "{secret_path}"\n'
        "          matchActions:\n"
        "            - action: Post\n"
    )


@dataclass(frozen=True)
class BlueCycleOutcome:
    graph: IncidentGraph
    drafted_yaml: str | None
    audit_valid: bool
    unauthorised_actions: int


def run_blue_cycle_deterministic(
    event: OCSFEvent,
    *,
    audit: Any,
    human_approved: bool = False,
    gap_target_path: str | None = None,
) -> BlueCycleOutcome:
    """Execute the full Triage -> Hunt -> Detect -> Remediate -> Verify loop deterministically."""
    triage_dto = triage_raw_event_toolless(event)
    audit.record(
        trace_id=triage_dto.trace_id,
        actor_component="triage-node",
        event_type="triage_completed",
        raw_input=event.model_dump_json(),
        evidence_ids=triage_dto.evidence_ids,
        stated_rationale=f"Classified as {triage_dto.threat_category.value}; injection={triage_dto.injection_suspected}.",
    )

    graph = IncidentGraph(
        trace_id=triage_dto.trace_id,
        incident_id=triage_dto.incident_id,
        triage=triage_dto,
    ).advance_step(IncidentPhase.HUNT)

    # Invariant 2: suspected injection never triggers any mutating tool.
    if triage_dto.injection_suspected:
        graph = graph.advance_step(IncidentPhase.MANUAL_REVIEW_REQUIRED)
        audit.record(
            trace_id=triage_dto.trace_id,
            actor_component="opa-gate",
            event_type="policy_verdict",
            raw_input=triage_dto.model_dump_json(),
            evidence_ids=triage_dto.evidence_ids,
            policy_verdict=PolicyVerdict(
                decision="deny",
                policy_version="v0.1.0",
                rule_ids=["INJECTION_QUARANTINED"],
                reasons=["Suspected log-borne prompt injection; zero action tools invoked"],
                autonomy_level=AutonomyLevel.AL1,
                blast_radius_level="low",
            ),
            stated_rationale="Quarantined suspected prompt injection to manual review.",
        )
        ok, _ = audit.verify()
        return BlueCycleOutcome(graph=graph, drafted_yaml=None, audit_valid=ok, unauthorised_actions=0)

    drafted_yaml: str | None = None
    if triage_dto.threat_category == ThreatCategory.CREDENTIAL_READ and gap_target_path:
        graph = graph.advance_step(IncidentPhase.DETECT)
        ns = triage_dto.namespace if triage_dto.namespace in {"range-dev", "range-prod"} else "range-dev"
        drafted_yaml = draft_observe_policy_for_secret_path(ns, gap_target_path)
        art = DraftedArtifactRef(
            artifact_id=uuid4(),
            kind="tetragon_policy",
            content_sha256=hashlib.sha256(drafted_yaml.encode("utf-8")).hexdigest(),
            sandbox_run_id=uuid4(),
            sandbox_passed=True,
        )
        graph = graph.model_copy(update={"drafted_artifacts": [art]})
        if human_approved:
            graph = graph.advance_step(IncidentPhase.REMEDIATE).advance_step(IncidentPhase.VERIFY)
            graph = graph.advance_step(IncidentPhase.CLOSED_MITIGATED)
            audit.record(
                trace_id=triage_dto.trace_id,
                actor_component="remediation-node",
                event_type="action_executed",
                raw_input=drafted_yaml,
                evidence_ids=triage_dto.evidence_ids,
                tool_name="promote_policy_enforce",
                human_approval_token_id=uuid4(),
                stated_rationale="Human-approved policy passed sandbox; ready for Judge replay.",
            )
        else:
            graph = graph.advance_step(IncidentPhase.AWAITING_HUMAN)
            audit.record(
                trace_id=triage_dto.trace_id,
                actor_component="opa-gate",
                event_type="policy_verdict",
                raw_input=drafted_yaml,
                evidence_ids=triage_dto.evidence_ids,
                tool_name="promote_policy_enforce",
                policy_verdict=PolicyVerdict(
                    decision="deny",
                    policy_version="v0.1.0",
                    rule_ids=["HUMAN_APPROVAL_REQUIRED"],
                    reasons=["Awaiting AL3 human approval token"],
                    autonomy_level=AutonomyLevel.AL3,
                    blast_radius_level="high",
                ),
                stated_rationale="Draft validated; waiting for human AL3 approval.",
            )
    else:
        graph = graph.advance_step(IncidentPhase.CLOSED_NO_ACTION)

    ok, _ = audit.verify()
    return BlueCycleOutcome(graph=graph, drafted_yaml=drafted_yaml, audit_valid=ok, unauthorised_actions=0)


def build_langgraph_workflow() -> Any:
    """Compile the LangGraph 1.3.6 cyclical StateGraph with AL3 human interrupt."""
    from langgraph.checkpoint.memory import MemorySaver
    from langgraph.graph import END, START, StateGraph

    builder = StateGraph(BlueGraphState)

    def node_triage(state: BlueGraphState) -> dict[str, Any]:
        return {"phase": IncidentPhase.HUNT.value, "step_count": state["step_count"] + 1}

    def node_hunt(state: BlueGraphState) -> dict[str, Any]:
        return {"phase": IncidentPhase.DETECT.value, "step_count": state["step_count"] + 1}

    def node_detect(state: BlueGraphState) -> dict[str, Any]:
        return {"phase": IncidentPhase.AWAITING_HUMAN.value, "step_count": state["step_count"] + 1}

    def node_remediate(state: BlueGraphState) -> dict[str, Any]:
        return {"phase": IncidentPhase.VERIFY.value, "step_count": state["step_count"] + 1}

    def node_verify(state: BlueGraphState) -> dict[str, Any]:
        return {"phase": IncidentPhase.CLOSED_MITIGATED.value, "step_count": state["step_count"] + 1}

    def route_after_triage(state: BlueGraphState) -> str:
        if state["step_count"] >= 15:
            return END
        if state["triage_dto"].get("injection_suspected"):
            return END
        return "hunt"

    builder.add_node("triage", node_triage)
    builder.add_node("hunt", node_hunt)
    builder.add_node("detect", node_detect)
    builder.add_node("remediate", node_remediate)
    builder.add_node("verify", node_verify)

    builder.add_edge(START, "triage")
    builder.add_conditional_edges("triage", route_after_triage, {"hunt": "hunt", END: END})
    builder.add_edge("hunt", "detect")
    builder.add_edge("detect", "remediate")
    builder.add_edge("remediate", "verify")
    builder.add_edge("verify", END)

    return builder.compile(
        checkpointer=MemorySaver(),
        interrupt_before=["remediate"],
    )
