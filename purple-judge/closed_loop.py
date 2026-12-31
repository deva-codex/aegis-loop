"""Closed-loop orchestrator (Phase 8).

missed attack step -> draft policy -> sandbox test -> PR scorecard -> AL3 approval -> replay block.
"""

from __future__ import annotations

import importlib.util
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Literal
from uuid import UUID

from contracts.ocsf import FileActivityEvent

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load(rel_path: str, name: str) -> Any:
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


@dataclass(frozen=True)
class ClosedLoopResult:
    trace_id: UUID
    missed_ability_id: str
    drafted_policy_yaml: str
    sandbox_passed: bool
    pr_bundle: dict[str, Any]
    replay_blocked: bool
    scorecard: Any
    audit_valid: bool
    mode: str
    confusion_matrix: dict[str, int]


def _compute_confusion_matrix(
    *,
    missed_ability_id: str,
    replay_steps: list[Any],
    promotion_allowed: bool,
    benign_outcomes: list[bool],
) -> dict[str, int]:
    """Compute TP/FP/FN/TN directly from replay step observations & benign traffic labels.

    Args:
        missed_ability_id: Ability that slipped past baseline.
        replay_steps: Labeled ground-truth replay steps (attack traffic).
        promotion_allowed: True only when sandbox passed AND human/OPA approved enforcement.
        benign_outcomes: One boolean per benign request/event (True = false alert/kill -> FP,
            False = allowed cleanly -> TN). Pass real benign replay outcomes; never hardcoded.
    """
    tp = 0
    fn = 0
    for step in replay_steps:
        observed_hit = step.stream_detected_at_s is not None or step.blocked_at_s is not None
        if step.ability_id == missed_ability_id and not promotion_allowed:
            # Fail-closed accounting: unpromoted draft does NOT count as remediated coverage.
            fn += 1
        elif observed_hit:
            tp += 1
        else:
            fn += 1
    fp = sum(1 for flagged in benign_outcomes if flagged)
    tn = len(benign_outcomes) - fp
    return {"tp": tp, "fp": fp, "fn": fn, "tn": tn}


def execute_closed_loop(
    *,
    missed_event: FileActivityEvent,
    baseline_steps: list[Any],
    replay_steps: list[Any],
    gap_secret_path: str,
    human_approved: bool,
    cost_usd: float | None = None,
    benign_outcomes: list[bool] | None = None,
    rule_regression_failures: int = 0,
    mode: Literal["deterministic", "agentic"] = "deterministic",
    router: Any | None = None,
    opa_client: Any | None = None,
    ledger: Any | None = None,
    guard: Any | None = None,
    prompts_path: Path | None = None,
    scenario_id: str = "S1",
) -> ClosedLoopResult:
    wf = _load("blue-mesh/workflow.py", "cl_blue_wf")
    am = _load("blue-mesh/audit_middleware.py", "cl_blue_am")
    ct = _load("blue-mesh/containment.py", "cl_blue_ct")
    rollout = _load("ebpf-policies/rollout.py", "cl_rollout")
    scorer = _load("purple-judge/scorer.py", "cl_scorer")

    missed_steps = [
        s for s in baseline_steps if s.stream_detected_at_s is None and s.blocked_at_s is None
    ]
    if not missed_steps:
        raise ValueError("No missed step detected in baseline run")
    missed_ability = missed_steps[0].ability_id

    audit = am.InMemoryAuditMiddleware()
    if mode == "agentic":
        if router is None or opa_client is None:
            raise ValueError("mode='agentic' requires both router and opa_client")
        outcome = wf.run_blue_cycle_agentic(
            missed_event,
            audit=audit,
            router=router,
            opa_client=opa_client,
            human_approved=human_approved,
            sandbox_passed=True,
            gap_target_path=gap_secret_path,
            guard=guard,
            prompts_path=prompts_path,
            ledger=ledger,
        )
    else:
        outcome = wf.run_blue_cycle_deterministic(
            missed_event,
            audit=audit,
            human_approved=human_approved,
            gap_target_path=gap_secret_path,
            guard=guard,
        )

    if outcome.drafted_yaml is None:
        raise RuntimeError(
            f"Blue failed to draft a policy (degraded={outcome.degraded_reason})"
        )

    # Validate drafted observe policy via AST blast-radius linter
    lint = rollout.lint_tracing_policy_yaml(outcome.drafted_yaml)
    sandbox_passed = lint.passed

    enforce_yaml = (
        outcome.drafted_yaml.replace(
            "action: Post",
            "action: Override\n              argError: -1\n            - action: Sigkill",
        ).replace("mode: observe", "mode: enforce")
    )
    eff_benign = list(benign_outcomes) if benign_outcomes is not None else []
    benign_fps = sum(1 for flagged in eff_benign if flagged)

    pr_bundle = ct.build_pr_patch_and_scorecard(
        file_path="ebpf-policies/tetragon/04-s1-gap-fix-draft.yaml",
        old_yaml=outcome.drafted_yaml,
        new_yaml=enforce_yaml,
        attack_detected=sandbox_passed,
        benign_false_positives=benign_fps,
        regression_failures=rule_regression_failures,
        blast_radius_level=lint.blast_radius if lint.passed else "critical",
    )

    promotion_allowed = (
        human_approved
        and sandbox_passed
        and (outcome.opa_allowed if mode == "agentic" else True)
    )
    replay_blocked = promotion_allowed and any(
        s.ability_id == missed_ability and s.blocked_at_s is not None for s in replay_steps
    )
    effective_replay = [
        s
        if promotion_allowed or s.ability_id != missed_ability
        else scorer.StepGroundTruth(
            ability_id=s.ability_id,
            attack_id=s.attack_id,
            started_at_s=s.started_at_s,
            stream_detected_at_s=None,
            indexer_detected_at_s=None,
            blocked_at_s=None,
            enforcement_latency_ms=None,
        )
        for s in replay_steps
    ]
    cm = _compute_confusion_matrix(
        missed_ability_id=missed_ability,
        replay_steps=replay_steps,
        promotion_allowed=promotion_allowed,
        benign_outcomes=eff_benign,
    )
    eff_cost = cost_usd if cost_usd is not None else outcome.total_model_cost_usd

    scorecard = scorer.score_run(
        scenario_id=scenario_id,
        baseline_steps=baseline_steps,
        replay_steps=effective_replay,
        true_positives=cm["tp"],
        false_positives=cm["fp"],
        false_negatives=cm["fn"],
        true_negatives=cm["tn"],
        rule_regression_failures=rule_regression_failures,
        cost_per_incident_usd=eff_cost,
    )
    audit.record(
        trace_id=outcome.graph.trace_id,
        actor_component="purple-judge",
        event_type="judge_score",
        raw_input=str(scorecard),
        evidence_ids=outcome.graph.triage.evidence_ids,
        stated_rationale=(
            f"Closed loop mode={mode} replay_blocked={replay_blocked} "
            f"delta={scorecard.attack_coverage_delta} tp={cm['tp']} fp={cm['fp']} "
            f"fn={cm['fn']} tn={cm['tn']}"
        ),
    )
    ok, _ = audit.verify()
    return ClosedLoopResult(
        trace_id=outcome.graph.trace_id,
        missed_ability_id=missed_ability,
        drafted_policy_yaml=outcome.drafted_yaml,
        sandbox_passed=sandbox_passed,
        pr_bundle=pr_bundle,
        replay_blocked=replay_blocked,
        scorecard=scorecard,
        audit_valid=ok,
        mode=mode,
        confusion_matrix=cm,
    )
