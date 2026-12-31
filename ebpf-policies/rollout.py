"""Safe rollout state machine & AST blast-radius linter for Tetragon policies.

Lifecycle:
  validate -> replay -> observe -> canary -> enforce -> (auto_rollback on health fail)

Enforces Phase 1/2/3 traps:
  - Every enforcement policy starts in observe mode (action: Post).
  - Rejects fentry/fexit with enforcement actions.
  - Rejects YAML anchors/aliases (alias-bomb protection), cluster-wide wildcards,
    empty podSelector, and NotIn namespace bypasses (ASI09).
"""

from __future__ import annotations

from dataclasses import dataclass, field
from enum import StrEnum
from typing import Any

import yaml

from contracts.mcp_tools import PROTECTED_NAMESPACES


class RolloutStage(StrEnum):
    DRAFT = "draft"
    VALIDATED = "validated"
    REPLAYED = "replayed"
    OBSERVE = "observe"
    CANARY = "canary"
    ENFORCE = "enforce"
    ROLLED_BACK = "rolled_back"


@dataclass(frozen=True)
class LintResult:
    passed: bool
    blast_radius: str
    errors: tuple[str, ...]


def lint_tracing_policy_yaml(yaml_text: str) -> LintResult:
    """Strict AST-level linter for Tetragon TracingPolicy/TracingPolicyNamespaced."""
    errors: list[str] = []
    if len(yaml_text) > 24576:
        return LintResult(False, "critical", ("YAML exceeds 24 KiB limit",))
    if "&" in yaml_text or "*" in yaml_text:
        # Block YAML anchors/aliases to prevent billion-laughs expansion bombs
        for line in yaml_text.splitlines():
            stripped = line.split("#", 1)[0]
            if " &" in stripped or " *" in stripped:
                return LintResult(False, "critical", ("YAML anchors/aliases are forbidden",))

    try:
        doc = yaml.safe_load(yaml_text)
    except yaml.YAMLError as exc:
        return LintResult(False, "critical", (f"YAML parse error: {exc}",))

    if not isinstance(doc, dict):
        return LintResult(False, "critical", ("Manifest must be a YAML mapping",))

    kind = doc.get("kind")
    if kind not in {"TracingPolicy", "TracingPolicyNamespaced"}:
        errors.append("kind must be TracingPolicy or TracingPolicyNamespaced")

    metadata = doc.get("metadata") or {}
    spec = doc.get("spec") or {}
    if not isinstance(spec, dict):
        return LintResult(False, "critical", ("spec must be a mapping",))

    has_enforce = False
    if kind == "TracingPolicyNamespaced":
        ns = metadata.get("namespace")
        if not ns:
            errors.append("TracingPolicyNamespaced requires metadata.namespace")
        elif ns in PROTECTED_NAMESPACES:
            errors.append(f"Protected namespace forbidden: {ns}")
        pod_sel = spec.get("podSelector") or {}
        if not isinstance(pod_sel, dict) or not pod_sel.get("matchLabels"):
            errors.append("podSelector.matchLabels must be non-empty")
    elif kind == "TracingPolicy":
        errors.append(
            "Prefer TracingPolicyNamespaced; cluster-scoped policies require explicit waiver"
        )

    for forbidden_hook in ("fentry", "fexit"):
        if forbidden_hook in spec:
            errors.append(f"{forbidden_hook} hooks are disallowed for enforcement policies")

    for hook_key in ("kprobes", "lsmhooks", "tracepoints"):
        hooks = spec.get(hook_key)
        if not isinstance(hooks, list):
            continue
        for hook in hooks:
            if not isinstance(hook, dict):
                continue
            for sel in hook.get("selectors", []) or []:
                if not isinstance(sel, dict):
                    continue
                for ns_rule in sel.get("matchNamespaces", []) or []:
                    if isinstance(ns_rule, dict) and ns_rule.get("operator") == "NotIn":
                        errors.append("NotIn namespace selector forbidden (broad blast radius)")
                for act in sel.get("matchActions", []) or []:
                    if isinstance(act, dict) and act.get("action") in {
                        "Override",
                        "Sigkill",
                        "Signal",
                    }:
                        has_enforce = True

    blast = "high" if has_enforce else "low"
    if errors:
        blast = "critical" if any("Protected" in e or "NotIn" in e for e in errors) else "high"
    return LintResult(passed=len(errors) == 0, blast_radius=blast, errors=tuple(errors))


@dataclass
class PolicyRolloutRecord:
    policy_name: str
    namespace: str
    stage: RolloutStage = RolloutStage.DRAFT
    lint_passed: bool = False
    attack_detected: bool = False
    benign_false_positives: int = -1
    observe_minutes_completed: int = 0
    canary_error_rate_pct: float = 0.0
    human_approved: bool = False
    history: list[RolloutStage] = field(default_factory=list)

    def _move(self, target: RolloutStage) -> None:
        self.history.append(self.stage)
        self.stage = target

    def validate(self, yaml_text: str) -> LintResult:
        res = lint_tracing_policy_yaml(yaml_text)
        if not res.passed:
            raise ValueError(f"Policy lint failed: {res.errors}")
        self.lint_passed = True
        self._move(RolloutStage.VALIDATED)
        return res

    def record_replay(self, *, attack_detected: bool, benign_fps: int) -> None:
        if self.stage != RolloutStage.VALIDATED:
            raise ValueError("Must validate before replay")
        if not attack_detected or benign_fps > 0:
            raise ValueError(
                f"Replay gate failed (attack_detected={attack_detected}, benign_fps={benign_fps})"
            )
        self.attack_detected = True
        self.benign_false_positives = benign_fps
        self._move(RolloutStage.REPLAYED)

    def enter_observe(self) -> None:
        if self.stage != RolloutStage.REPLAYED:
            raise ValueError("Must pass attack+benign replay before observe")
        self._move(RolloutStage.OBSERVE)

    def enter_canary(self, observe_minutes: int) -> None:
        if self.stage != RolloutStage.OBSERVE or observe_minutes < 10:
            raise ValueError("Must complete >= 10 minutes in observe before canary")
        self.observe_minutes_completed = observe_minutes
        self._move(RolloutStage.CANARY)

    def promote_enforce(self, *, canary_error_rate_pct: float, human_approved: bool) -> None:
        if self.stage != RolloutStage.CANARY:
            raise ValueError("Must pass canary before enforce")
        if canary_error_rate_pct > 5.0:
            self._move(RolloutStage.ROLLED_BACK)
            raise ValueError("Canary error rate > 5%; auto-rolled back")
        if not human_approved:
            raise ValueError("Human AL3 approval token required to promote enforce")
        self.canary_error_rate_pct = canary_error_rate_pct
        self.human_approved = True
        self._move(RolloutStage.ENFORCE)

    def rollback(self) -> None:
        self._move(RolloutStage.ROLLED_BACK)


def _extract_actions(doc: dict[str, Any]) -> set[str]:
    actions: set[str] = set()
    spec = doc.get("spec", {})
    for hook_key in ("kprobes", "lsmhooks", "tracepoints"):
        for hook in spec.get(hook_key, []) or []:
            for sel in hook.get("selectors", []) or []:
                for act in sel.get("matchActions", []) or []:
                    if "action" in act:
                        actions.add(act["action"])
    return actions
