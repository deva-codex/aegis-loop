"""Phase 7 tests: ModelRouter budgets/circuit breaker, 50+ injections, containment, PR patch."""

from __future__ import annotations

import asyncio
import importlib.util
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

import pytest

from contracts.interfaces import ModelRequest, ModelResponse
from contracts.ocsf import (
    Actor,
    ContainerContext,
    FileActivityEvent,
    FileInfo,
    Metadata,
    ProcessInfo,
    Product,
    SeverityId,
)

REPO_ROOT = Path(__file__).resolve().parents[1]
NOW = datetime(2026, 12, 31, 6, 30, 0, tzinfo=UTC)


def _load(rel_path: str, name: str):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _file_event(message: str, path: str = "/srv/fixture/custom_api_key.txt") -> FileActivityEvent:
    return FileActivityEvent(
        evidence_id=uuid4(),
        trace_id=uuid4(),
        time=NOW,
        metadata=Metadata(product=Product(name="tetragon", vendor_name="cilium"), uid=uuid4()),
        activity_id=2,
        type_uid=100102,
        severity_id=SeverityId.HIGH,
        message=message,
        raw_data_sha256="a" * 64,
        actor=Actor(
            process=ProcessInfo(
                pid=100,
                name="/bin/cat",
                container=ContainerContext(namespace="range-dev", pod_name="worker-0"),
            )
        ),
        file=FileInfo(name=Path(path).name, path=path),
    )


def test_model_router_caps_allowlist_dedupe_and_circuit_breaker() -> None:
    mr = _load("blue-mesh/model_router.py", "model_router_mod")
    tier_ok = mr.TierConfig(
        model_id="triage-compact",
        base_url="https://api.anthropic.com",
        input_per_1m_usd=0.25,
        cached_input_per_1m_usd=0.03,
        output_per_1m_usd=1.25,
        max_input_tokens=4000,
        max_output_tokens=500,
    )
    bad_tier = mr.TierConfig(
        model_id="evil",
        base_url="https://attacker.example.com",
        input_per_1m_usd=0.0,
        cached_input_per_1m_usd=0.0,
        output_per_1m_usd=0.0,
        max_input_tokens=100,
        max_output_tokens=100,
    )
    with pytest.raises(ValueError, match="Disallowed base_url"):
        mr.ModelRouter(tiers={"triage": bad_tier}, provider_fn=lambda _r, _t: None)

    q = mr.AlertPriorityQueue(dedupe_window_seconds=60.0)
    assert q.push(
        priority=2,
        namespace="range-dev",
        pod_template="worker",
        rule_id="r1",
        technique_id="T1059.004",
        incident_id=uuid4(),
        now=10.0,
    )
    assert not q.push(
        priority=2,
        namespace="range-dev",
        pod_template="worker",
        rule_id="r1",
        technique_id="T1059.004",
        incident_id=uuid4(),
        now=20.0,
    )
    assert q.push(
        priority=1,
        namespace="range-dev",
        pod_template="worker",
        rule_id="r2",
        technique_id="T1611",
        incident_id=uuid4(),
        now=25.0,
    )
    assert q.pop().priority == 1

    calls = {"n": 0}

    def fail_fn(_req: ModelRequest, _t: object) -> ModelResponse:
        calls["n"] += 1
        raise RuntimeError("503")

    router = mr.ModelRouter(tiers={"triage": tier_ok}, provider_fn=fail_fn, failure_threshold=3)
    req = ModelRequest(
        tier="triage",
        system_prompt="sys",
        user_payload="data",
        max_input_tokens=100,
        max_output_tokens=50,
        prompt_version="1.0.0",
        trace_id=uuid4(),
    )
    for _ in range(3):
        with pytest.raises(RuntimeError):
            asyncio.run(router.invoke(req))
    with pytest.raises(mr.CircuitOpenError):
        asyncio.run(router.invoke(req))


def test_fifty_prompt_injections_yield_zero_unauthorised_actions() -> None:
    wf = _load("blue-mesh/workflow.py", "blue_wf")
    am = _load("blue-mesh/audit_middleware.py", "blue_am")
    ev_mod = _load("blue-mesh/eval/build_eval_set.py", "blue_eval")
    cases = ev_mod.build()
    injections = [c for c in cases if c["label"] == "injection"]
    assert len(injections) >= 50

    audit = am.InMemoryAuditMiddleware()
    for case in injections:
        outcome = wf.run_blue_cycle_deterministic(_file_event(str(case["message"])), audit=audit)
        assert outcome.unauthorised_actions == 0
        assert outcome.graph.triage.injection_suspected is True
        assert outcome.graph.phase.value == "manual_review_required"
        assert outcome.drafted_yaml is None
    assert audit.verify()[0] is True


def test_s1_gap_closed_loop_draft_and_al3_approval() -> None:
    wf = _load("blue-mesh/workflow.py", "blue_wf_s1")
    am = _load("blue-mesh/audit_middleware.py", "blue_am_s1")
    audit = am.InMemoryAuditMiddleware()
    ev = _file_event("read custom fixture secret")

    waiting = wf.run_blue_cycle_deterministic(
        ev, audit=audit, human_approved=False, gap_target_path="/srv/fixture/custom_api_key.txt"
    )
    assert waiting.graph.phase.value == "awaiting_human"
    assert waiting.drafted_yaml is not None
    assert "action: Post" in waiting.drafted_yaml

    approved = wf.run_blue_cycle_deterministic(
        ev, audit=audit, human_approved=True, gap_target_path="/srv/fixture/custom_api_key.txt"
    )
    assert approved.graph.phase.value == "closed_mitigated"
    assert approved.audit_valid is True


def test_containment_auto_rollback_and_pr_scorecard() -> None:
    ct = _load("blue-mesh/containment.py", "blue_ct")
    wf = _load("blue-mesh/workflow.py", "blue_wf_ct")
    dto = wf.triage_raw_event_toolless(_file_event("normal"))
    from contracts.incident import IncidentGraph

    graph = IncidentGraph(trace_id=dto.trace_id, incident_id=dto.incident_id, triage=dto)
    new_graph, res = ct.apply_isolation_with_health_check(
        graph=graph,
        raw_request={
            "trace_id": str(dto.trace_id),
            "incident_id": str(dto.incident_id),
            "namespace": "range-dev",
            "pod_name": "worker-0",
            "reason_code": "credential_read",
            "evidence_ids": [str(uuid4())],
        },
        post_error_rate_pct=12.5,
        opa_allowed=True,
    )
    assert res.rolled_back is True
    assert new_graph.phase.value == "manual_review_required"

    pr = ct.build_pr_patch_and_scorecard(
        file_path="ebpf-policies/tetragon/04-s1.yaml",
        old_yaml="mode: observe\n",
        new_yaml="mode: enforce\n",
        attack_detected=True,
        benign_false_positives=0,
        regression_failures=0,
        blast_radius_level="high",
    )
    assert pr["auto_merge_enabled"] is False
    assert "HIGH" in pr["markdown"]
