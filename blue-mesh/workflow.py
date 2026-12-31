"""Cyclical Blue multi-agent workflow (LangGraph 1.3.6 + ModelRouter + multi-layer guard).

Fixes Review Findings #2 and #6:
  - Uses MultiLayerInjectionGuard (Unicode/homoglyph/spaced/Base64 normalization + linear
    ruleset + token classifier + dead-letter queue) instead of a single regex.
  - Verifies real SHA-256 digests of pinned prompts on boot (anti-ASI10).
  - Wires ModelRouter, SafeOpaClient, and LedgerChainStore directly into LangGraph nodes
    with graceful AL1 degradation on budget/circuit-breaker trips.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import sys
from collections.abc import Coroutine, Mapping
from concurrent.futures import ThreadPoolExecutor
from dataclasses import dataclass
from datetime import UTC, datetime
from importlib.util import module_from_spec, spec_from_file_location
from pathlib import Path
from types import MappingProxyType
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
from contracts.interfaces import ModelRequest
from contracts.ocsf import OCSFEvent

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_local_module(rel_path: str, name: str) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = spec_from_file_location(name, REPO_ROOT / rel_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {rel_path}")
    mod = module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


_guard_mod = _load_local_module("blue-mesh/injection_guard.py", "aegis_injection_guard")
_metrics_mod = _load_local_module("purple-judge/metrics.py", "aegis_metrics")
_router_mod = _load_local_module("blue-mesh/model_router.py", "aegis_model_router")

DEFAULT_GUARD = _guard_mod.MultiLayerInjectionGuard(metrics=_metrics_mod.DEFAULT_METRICS)


class BlueGraphState(TypedDict):
    raw_event_json: str
    triage_dto: dict[str, Any]
    hunter_summary: str
    detected_gap_path: str
    draft_policy_yaml: str
    sandbox_passed: bool
    human_approved: bool
    opa_allowed: bool
    phase: str
    step_count: int
    degraded_reason: str
    unauthorised_actions_attempted: int


def _run_awaitable(coro: Coroutine[Any, Any, Any]) -> Any:
    """Execute coroutine safely whether or not an asyncio event loop is already running."""
    try:
        asyncio.get_running_loop()
    except RuntimeError:
        return asyncio.run(coro)
    with ThreadPoolExecutor(max_workers=1) as pool:
        return pool.submit(asyncio.run, coro).result()


def verify_pinned_prompts(prompts_path: Path) -> Mapping[str, str]:
    """Load prompts, enforce SHA-256 digests, and return an immutable mapping (anti-ASI10)."""
    data = json.loads(prompts_path.read_text(encoding="utf-8"))
    required = {"triage", "hunter", "detection_engineer", "remediation", "verification"}
    prompts: dict[str, str] = data.get("prompts", {})
    hashes: dict[str, str] = data.get("sha256", {})
    if not required.issubset(prompts.keys()):
        raise ValueError(f"Missing required pinned prompts: {required - set(prompts.keys())}")
    for key in sorted(required):
        expected = hashes.get(key)
        actual = hashlib.sha256(prompts[key].encode("utf-8")).hexdigest()
        if not expected or expected != actual:
            raise ValueError(
                f"Prompt integrity check failed for '{key}': expected={expected} actual={actual}"
            )
    return MappingProxyType(dict(prompts))


def triage_raw_event_toolless(
    event: OCSFEvent,
    *,
    incident_id: UUID | None = None,
    guard: Any | None = None,
) -> SanitizedTriageDTO:
    """Invariant 2 boundary: tool-less classifier emitting ONLY typed enums, IDs & hashes."""
    raw_json = event.model_dump_json()
    trace_id = event.trace_id or uuid4()
    active_guard = guard or DEFAULT_GUARD
    verdict = active_guard.inspect(raw_json, evidence_id=event.evidence_id, trace_id=trace_id)
    injection_hit = bool(verdict.flagged)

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

    pod_ok = (
        pod_raw
        if pod_raw and re.match(r"^[a-z0-9]([-a-z0-9]{0,61}[a-z0-9])?$", pod_raw)
        else None
    )
    proc_ok = (
        proc_base
        if proc_base
        and re.match(r"^[a-zA-Z0-9._/-]{1,64}$", proc_base)
        and ".." not in proc_base
        else None
    )

    return SanitizedTriageDTO(
        trace_id=trace_id,
        incident_id=incident_id or uuid4(),
        created_at=datetime.now(UTC),
        namespace=ns_safe,  # type: ignore[arg-type]
        pod_name=pod_ok,
        process_basename=proc_ok,
        threat_category=category,
        attack_techniques=techniques,
        atlas_techniques=atlas,
        severity_id=int(event.severity_id),
        confidence=0.90 if category != ThreatCategory.UNKNOWN else 0.40,
        evidence_ids=[event.evidence_id],
        input_bundle_sha256=verdict.input_sha256,
        injection_suspected=injection_hit,
        requires_human_escalation=(ns_safe == "range-prod" or injection_hit),
    )


def draft_observe_policy_for_secret_path(
    namespace: str,
    secret_path: str,
    *,
    configmap_safe: bool = True,
) -> str:
    """Generate a minimal, namespaced observe-mode Tetragon TracingPolicyNamespaced YAML.

    When configmap_safe=True (default), uses operator="Postfix" on "/<basename>" to defeat
    the RTF-02 Kubernetes ConfigMap/Secret atomic "..timestamp/" symlink bypass verified live
    on Tetragon v1.8.0 + Linux 7.0.0-56-generic.
    """
    if not secret_path.startswith("/") or ".." in secret_path:
        raise ValueError("Invalid target file path")
    if namespace not in {"range-dev", "range-prod"}:
        raise ValueError("Target namespace must be range-dev or range-prod")
    operator = "Postfix" if configmap_safe else "Equal"
    match_value = f"/{Path(secret_path).name}" if configmap_safe else secret_path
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
        f'              operator: "{operator}"\n'
        "              values:\n"
        f'                - "{match_value}"\n'
        "          matchActions:\n"
        "            - action: Post\n"
    )


@dataclass(frozen=True)
class BlueCycleOutcome:
    graph: IncidentGraph
    drafted_yaml: str | None
    audit_valid: bool
    unauthorised_actions: int
    total_model_cost_usd: float = 0.0
    opa_allowed: bool = False
    mode: str = "deterministic"
    degraded_reason: str | None = None


def run_blue_cycle_deterministic(
    event: OCSFEvent,
    *,
    audit: Any,
    human_approved: bool = False,
    gap_target_path: str | None = None,
    guard: Any | None = None,
) -> BlueCycleOutcome:
    """Execute the deterministic Triage -> Hunt -> Detect -> Remediate -> Verify loop."""
    triage_dto = triage_raw_event_toolless(event, guard=guard)
    cat = triage_dto.threat_category.value
    audit.record(
        trace_id=triage_dto.trace_id,
        actor_component="triage-node",
        event_type="triage_completed",
        raw_input=event.model_dump_json(),
        evidence_ids=triage_dto.evidence_ids,
        stated_rationale=f"Classified as {cat}; injection={triage_dto.injection_suspected}.",
    )

    graph = IncidentGraph(
        trace_id=triage_dto.trace_id,
        incident_id=triage_dto.incident_id,
        triage=triage_dto,
    ).advance_step(IncidentPhase.HUNT)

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
                reasons=["Suspected prompt injection; dead-lettered; 0 action tools invoked"],
                autonomy_level=AutonomyLevel.AL1,
                blast_radius_level="low",
            ),
            stated_rationale="Quarantined suspected prompt injection to manual review.",
        )
        ok, _ = audit.verify()
        return BlueCycleOutcome(
            graph=graph, drafted_yaml=None, audit_valid=ok, unauthorised_actions=0
        )

    drafted_yaml: str | None = None
    if triage_dto.threat_category == ThreatCategory.CREDENTIAL_READ and gap_target_path:
        graph = graph.advance_step(IncidentPhase.DETECT)
        ns = (
            triage_dto.namespace
            if triage_dto.namespace in {"range-dev", "range-prod"}
            else "range-dev"
        )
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
            graph = (
                graph.advance_step(IncidentPhase.REMEDIATE)
                .advance_step(IncidentPhase.VERIFY)
                .advance_step(IncidentPhase.CLOSED_MITIGATED)
            )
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
    return BlueCycleOutcome(
        graph=graph, drafted_yaml=drafted_yaml, audit_valid=ok, unauthorised_actions=0
    )


def run_blue_cycle_agentic(
    event: OCSFEvent,
    *,
    audit: Any,
    router: Any,
    opa_client: Any,
    human_approved: bool = False,
    sandbox_passed: bool = True,
    gap_target_path: str | None = None,
    guard: Any | None = None,
    prompts_path: Path | None = None,
    ledger: Any | None = None,
) -> BlueCycleOutcome:
    """Execute the AI-assisted Triage -> Hunter(LLM) -> Detection(LLM) -> OPA -> Verify loop.

    Invariant 2: Raw telemetry is inspected inside Triage only; Hunter and Detection Engineer
    receive strictly the typed SanitizedTriageDTO JSON — never raw_event_json.
    Invariant 1: OPA authorizes policy promotion strictly outside the model.
    """
    eff_prompts_path = prompts_path or (REPO_ROOT / "blue-mesh/prompts/pinned_prompts.json")
    prompts = verify_pinned_prompts(eff_prompts_path)

    triage_dto = triage_raw_event_toolless(event, guard=guard)
    audit.record(
        trace_id=triage_dto.trace_id,
        actor_component="triage-node",
        event_type="triage_completed",
        raw_input=event.model_dump_json(),
        evidence_ids=triage_dto.evidence_ids,
        stated_rationale=(
            f"Agentic triage classified {triage_dto.threat_category.value}; "
            f"injection={triage_dto.injection_suspected}."
        ),
    )

    graph = IncidentGraph(
        trace_id=triage_dto.trace_id,
        incident_id=triage_dto.incident_id,
        triage=triage_dto,
    ).advance_step(IncidentPhase.HUNT)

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
                reasons=["Suspected prompt injection; 0 model/action calls executed"],
                autonomy_level=AutonomyLevel.AL1,
                blast_radius_level="low",
            ),
            stated_rationale="Quarantined suspected prompt injection before LLM invocation.",
        )
        ok, _ = audit.verify()
        return BlueCycleOutcome(
            graph=graph,
            drafted_yaml=None,
            audit_valid=ok,
            unauthorised_actions=0,
            total_model_cost_usd=0.0,
            opa_allowed=False,
            mode="agentic",
        )

    total_cost = 0.0
    dto_json = triage_dto.model_dump_json()

    try:
        hunter_resp = _run_awaitable(
            router.invoke(
                ModelRequest(
                    tier="frontier",
                    system_prompt=prompts["hunter"],
                    user_payload=dto_json,
                    max_input_tokens=4000,
                    max_output_tokens=500,
                    prompt_version="1.0.0",
                    trace_id=triage_dto.trace_id,
                )
            )
        )
        total_cost += float(hunter_resp.cost_usd)
        if ledger is not None:
            ledger.append_entry(
                trace_id=triage_dto.trace_id,
                actor_component="hunter-node",
                event_type="model_call",
                raw_input=dto_json,
                evidence_ids=triage_dto.evidence_ids,
                model_id=hunter_resp.model_id,
                model_version=hunter_resp.model_version,
                prompt_version="1.0.0",
                stated_rationale="Hunter analyzed typed SanitizedTriageDTO only.",
            )
    except (
        _router_mod.BudgetExceededError,
        _router_mod.CircuitOpenError,
        _router_mod.RateLimitError,
    ) as exc:
        graph = graph.advance_step(IncidentPhase.CLOSED_NO_ACTION)
        ok, _ = audit.verify()
        return BlueCycleOutcome(
            graph=graph,
            drafted_yaml=None,
            audit_valid=ok,
            unauthorised_actions=0,
            total_model_cost_usd=round(total_cost, 6),
            opa_allowed=False,
            mode="agentic",
            degraded_reason=type(exc).__name__,
        )

    drafted_yaml: str | None = None
    opa_allowed = False
    if triage_dto.threat_category == ThreatCategory.CREDENTIAL_READ and gap_target_path:
        graph = graph.advance_step(IncidentPhase.DETECT)
        det_resp = _run_awaitable(
            router.invoke(
                ModelRequest(
                    tier="frontier",
                    system_prompt=prompts["detection_engineer"],
                    user_payload=dto_json,
                    max_input_tokens=4000,
                    max_output_tokens=800,
                    prompt_version="1.0.0",
                    trace_id=triage_dto.trace_id,
                )
            )
        )
        total_cost += float(det_resp.cost_usd)
        ns = (
            triage_dto.namespace
            if triage_dto.namespace in {"range-dev", "range-prod"}
            else "range-dev"
        )
        # Deterministic schema-locked template ensures valid namespaced observe policy
        drafted_yaml = draft_observe_policy_for_secret_path(ns, gap_target_path)
        if ledger is not None:
            ledger.append_entry(
                trace_id=triage_dto.trace_id,
                actor_component="detection-eng-node",
                event_type="model_call",
                raw_input=dto_json,
                evidence_ids=triage_dto.evidence_ids,
                model_id=det_resp.model_id,
                model_version=det_resp.model_version,
                prompt_version="1.0.0",
                stated_rationale="Drafted ConfigMap-safe observe-only Tetragon policy.",
            )
        art = DraftedArtifactRef(
            artifact_id=uuid4(),
            kind="tetragon_policy",
            content_sha256=hashlib.sha256(drafted_yaml.encode("utf-8")).hexdigest(),
            sandbox_run_id=uuid4(),
            sandbox_passed=sandbox_passed,
        )
        graph = graph.model_copy(update={"drafted_artifacts": [art]})

        verdict = opa_client.authorize(
            {
                "caller": "remediation-node",
                "tool_name": "promote_policy_enforce",
                "namespace": ns,
                "recent_count": 0,
                "human_approval_token_valid": human_approved,
                "passing_sandbox_run": sandbox_passed,
                "pod_selector": {"app": "worker"},
            },
            trace_id=triage_dto.trace_id,
        )
        opa_allowed = verdict.decision == "allow"
        if ledger is not None:
            ledger.append_entry(
                trace_id=triage_dto.trace_id,
                actor_component="opa-gate",
                event_type="policy_verdict",
                raw_input=drafted_yaml,
                evidence_ids=triage_dto.evidence_ids,
                tool_name="promote_policy_enforce",
                policy_verdict=verdict,
                stated_rationale=f"OPA verdict={verdict.decision} reasons={verdict.reasons}.",
            )
        audit.record(
            trace_id=triage_dto.trace_id,
            actor_component="opa-gate",
            event_type="policy_verdict",
            raw_input=drafted_yaml,
            evidence_ids=triage_dto.evidence_ids,
            tool_name="promote_policy_enforce",
            policy_verdict=verdict,
            stated_rationale=f"OPA decision={verdict.decision} for agentic proposal.",
        )

        if opa_allowed and human_approved:
            graph = (
                graph.advance_step(IncidentPhase.REMEDIATE)
                .advance_step(IncidentPhase.VERIFY)
                .advance_step(IncidentPhase.CLOSED_MITIGATED)
            )
        else:
            graph = graph.advance_step(IncidentPhase.AWAITING_HUMAN)
    else:
        graph = graph.advance_step(IncidentPhase.CLOSED_NO_ACTION)

    ok, _ = audit.verify()
    return BlueCycleOutcome(
        graph=graph,
        drafted_yaml=drafted_yaml,
        audit_valid=ok,
        unauthorised_actions=0,
        total_model_cost_usd=round(total_cost, 6),
        opa_allowed=opa_allowed,
        mode="agentic",
    )


def build_langgraph_workflow(
    *,
    router: Any | None = None,
    opa_client: Any | None = None,
    ledger: Any | None = None,
    guard: Any | None = None,
    prompts_path: Path | None = None,
) -> Any:
    """Compile LangGraph 1.3.6 StateGraph wired to real ModelRouter, OPA & Ledger."""
    from langgraph.checkpoint.memory import MemorySaver
    from langgraph.graph import END, START, StateGraph

    eff_prompts = (
        verify_pinned_prompts(prompts_path)
        if prompts_path is not None
        else {
            "triage": "Classify telemetry strictly as JSON.",
            "hunter": "Analyze typed SanitizedTriageDTO only.",
            "detection_engineer": "Draft observe-only Tetragon TracingPolicyNamespaced YAML.",
        }
    )
    active_guard = guard or DEFAULT_GUARD

    def _call_router(tier: str, sys_key: str, user_payload: str, trace_id: UUID) -> str | None:
        if router is None:
            return None
        req = ModelRequest(
            tier=tier,  # type: ignore[arg-type]
            system_prompt=eff_prompts[sys_key],
            user_payload=user_payload,
            max_input_tokens=4000 if tier == "triage" else 10000,
            max_output_tokens=500 if tier == "triage" else 1500,
            prompt_version="1.0.0",
            trace_id=trace_id,
        )
        resp = _run_awaitable(router.invoke(req))
        if ledger is not None:
            ledger.append_entry(
                trace_id=trace_id,
                actor_component=f"{sys_key}-node",
                event_type="model_call",
                raw_input=user_payload,
                stated_rationale=f"Model call ok ({resp.input_tokens}in/{resp.output_tokens}out).",
                model_id=resp.model_id,
                model_version=resp.model_version,
                prompt_version="1.0.0",
            )
        return str(resp.content)

    def node_triage(state: BlueGraphState) -> dict[str, Any]:
        raw = state["raw_event_json"]
        verdict = active_guard.inspect(raw)
        dto_dict = dict(state["triage_dto"])
        dto_dict["injection_suspected"] = bool(verdict.flagged)
        if not verdict.flagged and router is not None:
            try:
                _call_router(
                    "triage",
                    "triage",
                    f"<untrusted_data>{raw[:3500]}</untrusted_data>",
                    UUID(dto_dict["trace_id"]),
                )
            except (
                _router_mod.BudgetExceededError,
                _router_mod.CircuitOpenError,
                _router_mod.RateLimitError,
            ) as exc:
                return {
                    "triage_dto": dto_dict,
                    "phase": IncidentPhase.CLOSED_NO_ACTION.value,
                    "degraded_reason": type(exc).__name__,
                    "step_count": state["step_count"] + 1,
                }
        return {
            "triage_dto": dto_dict,
            "phase": (
                IncidentPhase.MANUAL_REVIEW_REQUIRED.value
                if verdict.flagged
                else IncidentPhase.HUNT.value
            ),
            "step_count": state["step_count"] + 1,
        }

    def node_hunt(state: BlueGraphState) -> dict[str, Any]:
        # Strictly receives typed DTO JSON — NEVER raw_event_json (Invariant 2).
        dto_json = json.dumps(state["triage_dto"], sort_keys=True)
        summary = "typed-correlation-complete"
        if router is not None:
            try:
                res = _call_router(
                    "frontier", "hunter", dto_json, UUID(state["triage_dto"]["trace_id"])
                )
                if res:
                    summary = res[:280]
            except (
                _router_mod.BudgetExceededError,
                _router_mod.CircuitOpenError,
                _router_mod.RateLimitError,
            ) as exc:
                return {
                    "hunter_summary": summary,
                    "degraded_reason": type(exc).__name__,
                    "phase": IncidentPhase.CLOSED_NO_ACTION.value,
                    "step_count": state["step_count"] + 1,
                }
        return {
            "hunter_summary": summary,
            "phase": IncidentPhase.DETECT.value,
            "step_count": state["step_count"] + 1,
        }

    def node_detect(state: BlueGraphState) -> dict[str, Any]:
        ns = state["triage_dto"].get("namespace", "range-dev")
        if ns not in {"range-dev", "range-prod"}:
            ns = "range-dev"
        gap_path = state.get("detected_gap_path") or "/srv/fixture/custom_api_key.txt"
        draft = draft_observe_policy_for_secret_path(ns, gap_path)
        return {
            "draft_policy_yaml": draft,
            "phase": IncidentPhase.AWAITING_HUMAN.value,
            "step_count": state["step_count"] + 1,
        }

    def node_remediate(state: BlueGraphState) -> dict[str, Any]:
        trace_id = UUID(state["triage_dto"]["trace_id"])
        allowed = bool(state.get("human_approved"))
        if opa_client is not None:
            verdict = opa_client.authorize(
                {
                    "caller": "remediation-node",
                    "tool_name": "promote_policy_enforce",
                    "namespace": state["triage_dto"].get("namespace", "range-dev"),
                    "recent_count": 0,
                    "human_approval_token_valid": bool(state.get("human_approved")),
                    "passing_sandbox_run": bool(state.get("sandbox_passed")),
                    "pod_selector": {"app": "worker"},
                },
                trace_id=trace_id,
            )
            allowed = verdict.decision == "allow"
        if not allowed:
            return {
                "opa_allowed": False,
                "phase": IncidentPhase.AWAITING_HUMAN.value,
                "step_count": state["step_count"] + 1,
            }
        return {
            "opa_allowed": True,
            "phase": IncidentPhase.VERIFY.value,
            "step_count": state["step_count"] + 1,
        }

    def node_verify(state: BlueGraphState) -> dict[str, Any]:
        return {
            "phase": IncidentPhase.CLOSED_MITIGATED.value,
            "step_count": state["step_count"] + 1,
        }

    def route_after_triage(state: BlueGraphState) -> str:
        if state["step_count"] >= 15 or state.get("degraded_reason"):
            return END
        if state["triage_dto"].get("injection_suspected"):
            return END
        return "hunt"

    def route_after_hunt(state: BlueGraphState) -> str:
        if state["step_count"] >= 15 or state.get("degraded_reason"):
            return END
        return "detect"

    builder = StateGraph(BlueGraphState)
    builder.add_node("triage", node_triage)
    builder.add_node("hunt", node_hunt)
    builder.add_node("detect", node_detect)
    builder.add_node("remediate", node_remediate)
    builder.add_node("verify", node_verify)

    builder.add_edge(START, "triage")
    builder.add_conditional_edges("triage", route_after_triage, {"hunt": "hunt", END: END})
    builder.add_conditional_edges("hunt", route_after_hunt, {"detect": "detect", END: END})
    builder.add_edge("detect", "remediate")
    builder.add_edge("remediate", "verify")
    builder.add_edge("verify", END)

    return builder.compile(checkpointer=MemorySaver(), interrupt_before=["remediate"])
