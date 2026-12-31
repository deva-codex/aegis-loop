"""Phase 8 tests: Judge metrics, ledger DDL/checkpoint, and full S1 closed loop."""

from __future__ import annotations

import importlib.util
import sys
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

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


def test_scorer_and_full_s1_closed_loop() -> None:
    scorer = _load("purple-judge/scorer.py", "judge_scorer")
    cl = _load("purple-judge/closed_loop.py", "judge_cl")
    lw = _load("purple-judge/ledger_writer.py", "judge_lw")

    baseline = [
        scorer.StepGroundTruth("a1", "T1059.004", 0.0, stream_detected_at_s=0.4),
        scorer.StepGroundTruth("a2", "T1611", 2.0, stream_detected_at_s=2.6),
        scorer.StepGroundTruth(
            "a3", "T1552.001", 4.0, stream_detected_at_s=None, blocked_at_s=None
        ),
        scorer.StepGroundTruth("a4", "T1041", 6.0, stream_detected_at_s=6.5),
    ]
    replay = [
        scorer.StepGroundTruth(
            "a1",
            "T1059.004",
            100.0,
            stream_detected_at_s=100.2,
            blocked_at_s=100.2,
            enforcement_latency_ms=4.1,
        ),
        scorer.StepGroundTruth("a2", "T1611", 102.0, stream_detected_at_s=102.3),
        scorer.StepGroundTruth(
            "a3",
            "T1552.001",
            104.0,
            stream_detected_at_s=104.1,
            indexer_detected_at_s=130.0,
            blocked_at_s=104.1,
            enforcement_latency_ms=3.2,
        ),
        scorer.StepGroundTruth(
            "a4",
            "T1041",
            106.0,
            stream_detected_at_s=106.2,
            blocked_at_s=106.2,
            enforcement_latency_ms=2.8,
        ),
    ]

    missed_ev = FileActivityEvent(
        evidence_id=uuid4(),
        trace_id=uuid4(),
        time=NOW,
        metadata=Metadata(product=Product(name="tetragon", vendor_name="cilium"), uid=uuid4()),
        activity_id=2,
        type_uid=100102,
        severity_id=SeverityId.HIGH,
        raw_data_sha256="c" * 64,
        actor=Actor(
            process=ProcessInfo(
                pid=99,
                name="/bin/cat",
                container=ContainerContext(namespace="range-dev", pod_name="worker-0"),
            )
        ),
        file=FileInfo(name="custom_api_key.txt", path="/srv/fixture/custom_api_key.txt"),
    )

    res_wait = cl.execute_closed_loop(
        missed_event=missed_ev,
        baseline_steps=baseline,
        replay_steps=replay,
        gap_secret_path="/srv/fixture/custom_api_key.txt",  # noqa: S106
        human_approved=False,
        cost_usd=0.14,
        benign_outcomes=[False] * 20,
    )
    assert res_wait.sandbox_passed is True
    assert res_wait.replay_blocked is False
    assert res_wait.pr_bundle["auto_merge_enabled"] is False
    assert res_wait.confusion_matrix == {"tp": 3, "fp": 0, "fn": 1, "tn": 20}
    assert res_wait.scorecard.recall == 0.75
    assert res_wait.scorecard.attack_coverage_after == 0.75

    res_done = cl.execute_closed_loop(
        missed_event=missed_ev,
        baseline_steps=baseline,
        replay_steps=replay,
        gap_secret_path="/srv/fixture/custom_api_key.txt",  # noqa: S106
        human_approved=True,
        cost_usd=0.14,
        benign_outcomes=[False] * 19 + [True],
    )
    assert res_done.replay_blocked is True
    assert 'operator: "Postfix"' in res_done.drafted_policy_yaml
    assert res_done.confusion_matrix == {"tp": 4, "fp": 1, "fn": 0, "tn": 19}
    assert res_done.scorecard.attack_coverage_before == 0.75
    assert res_done.scorecard.attack_coverage_after == 1.0
    assert res_done.scorecard.attack_coverage_delta == 0.25
    assert res_done.scorecard.false_positive_rate == 0.05
    assert res_done.audit_valid is True

    cp = lw.build_checkpoint(up_to_seq=3, tip_hash="d" * 64, signer_key_id="ledger-k1")
    assert cp.up_to_seq == 3
    assert "REVOKE UPDATE, DELETE, TRUNCATE" in lw.LEDGER_SCHEMA_SQL
