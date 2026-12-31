"""Phase 5 tests: Tetragon manifests, Falco rules, Sigma dual-translation, rollout gates."""

from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

import pytest
import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load(rel_path: str, mod_name: str):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(mod_name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[mod_name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_all_tetragon_manifests_pass_blast_radius_linter() -> None:
    rollout = _load("ebpf-policies/rollout.py", "ebpf_rollout")
    policies = sorted((REPO_ROOT / "ebpf-policies/tetragon").glob("*.yaml"))
    assert len(policies) == 6
    for path in policies:
        res = rollout.lint_tracing_policy_yaml(path.read_text(encoding="utf-8"))
        assert res.passed is True, f"{path.name}: {res.errors}"


def test_linter_rejects_alias_bomb_fentry_protected_ns_and_notin() -> None:
    rollout = _load("ebpf-policies/rollout.py", "ebpf_rollout_neg")

    bad_alias = "a: &bomb [1, 2]\nb: *bomb\n"
    assert not rollout.lint_tracing_policy_yaml(bad_alias).passed

    bad_ns = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: x
  namespace: kube-system
spec:
  podSelector:
    matchLabels:
      app: coredns
  lsmhooks: []
"""
    res_ns = rollout.lint_tracing_policy_yaml(bad_ns)
    assert not res_ns.passed
    assert res_ns.blast_radius == "critical"

    bad_fentry = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: x
  namespace: range-dev
spec:
  podSelector:
    matchLabels:
      app: worker
  fentry:
    - call: sys_open
"""
    assert not rollout.lint_tracing_policy_yaml(bad_fentry).passed

    bad_notin = """
apiVersion: cilium.io/v1alpha1
kind: TracingPolicyNamespaced
metadata:
  name: x
  namespace: range-dev
spec:
  podSelector:
    matchLabels:
      app: worker
  kprobes:
    - call: sys_openat
      selectors:
        - matchNamespaces:
            - operator: NotIn
              values: ["none"]
"""
    assert not rollout.lint_tracing_policy_yaml(bad_notin).passed


def test_safe_rollout_happy_path_and_canary_auto_rollback() -> None:
    rollout = _load("ebpf-policies/rollout.py", "ebpf_rollout_fsm")
    text = (REPO_ROOT / "ebpf-policies/tetragon/01-tmp-exec-observe.yaml").read_text("utf-8")

    rec = rollout.PolicyRolloutRecord("aegis-tmp-exec-observe", "range-dev")
    rec.validate(text)
    with pytest.raises(ValueError, match="Must pass attack"):
        rec.enter_observe()
    rec.record_replay(attack_detected=True, benign_fps=0)
    rec.enter_observe()
    rec.enter_canary(observe_minutes=15)
    rec.promote_enforce(canary_error_rate_pct=0.2, human_approved=True)
    assert rec.stage == rollout.RolloutStage.ENFORCE

    rec_bad = rollout.PolicyRolloutRecord("canary-fail", "range-dev")
    rec_bad.validate(text)
    rec_bad.record_replay(attack_detected=True, benign_fps=0)
    rec_bad.enter_observe()
    rec_bad.enter_canary(observe_minutes=10)
    with pytest.raises(ValueError, match="auto-rolled back"):
        rec_bad.promote_enforce(canary_error_rate_pct=9.5, human_approved=True)
    assert rec_bad.stage == rollout.RolloutStage.ROLLED_BACK


def test_sigma_dual_translation_wcs_and_opensearch_dsl() -> None:
    tr = _load("ebpf-policies/sigma/translate_sigma.py", "sigma_tr")
    rules = sorted((REPO_ROOT / "ebpf-policies/sigma").glob("*.yml"))
    assert len(rules) == 4
    for path in rules:
        raw = path.read_text(encoding="utf-8")
        rule = tr.load_sigma_rule(path)
        wcs = tr.to_wazuh5_wcs_sigma(rule)
        dsl = tr.to_opensearch_dsl(raw)
        assert wcs["x-aegis-target"] == "wazuh-5.0-wcs"
        assert "query" in dsl or "queries" in dsl


def test_falco_rules_and_wazuh5_decoder_parse_cleanly() -> None:
    falco = yaml.safe_load((REPO_ROOT / "ebpf-policies/falco/aegis_rules.yaml").read_text("utf-8"))
    rules = [item for item in falco if "rule" in item]
    assert len(rules) == 3

    decoder = yaml.safe_load(
        (REPO_ROOT / "ebpf-policies/wazuh/decoders/aegis-ocsf-decoder.yaml").read_text("utf-8")
    )
    assert decoder["type"] == "decoder"
    assert {"check", "parse", "normalize"}.issubset(decoder.keys())
