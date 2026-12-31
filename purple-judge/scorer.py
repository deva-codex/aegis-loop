"""Deterministic Purple Judge scorer (Phase 8).

Ground truth comes from Caldera operation logs + labeled scenario manifests.
Exact timing definitions:
  - MTTD_stream:  first matching OCSF event in Redpanda  - Caldera ability start
  - MTTD_indexer: first Wazuh 5.0.0 indexer finding      - Caldera ability start
  - MTTR:         verified block/containment confirmed   - Caldera ability start
  - Enforcement latency: Tetragon Override/Sigkill ts    - syscall attempt ts
"""

from __future__ import annotations

import statistics
from dataclasses import dataclass


@dataclass(frozen=True)
class StepGroundTruth:
    ability_id: str
    attack_id: str
    started_at_s: float
    stream_detected_at_s: float | None = None
    indexer_detected_at_s: float | None = None
    blocked_at_s: float | None = None
    enforcement_latency_ms: float | None = None


@dataclass(frozen=True)
class EvaluationScorecard:
    scenario_id: str
    mttd_stream_s: float | None
    mttd_indexer_s: float | None
    mttr_s: float | None
    attack_coverage_before: float
    attack_coverage_after: float
    attack_coverage_delta: float
    precision: float
    recall: float
    false_positive_rate: float
    rule_regression_failures: int
    enforcement_latency_p50_ms: float | None
    enforcement_latency_p95_ms: float | None
    cost_per_incident_usd: float


def _safe_div(num: float, den: float) -> float:
    return round(num / den, 4) if den > 0 else 0.0


def _p95(values: list[float]) -> float | None:
    if not values:
        return None
    s = sorted(values)
    idx = min(len(s) - 1, int(round(0.95 * (len(s) - 1))))
    return round(s[idx], 2)


def score_run(
    *,
    scenario_id: str,
    baseline_steps: list[StepGroundTruth],
    replay_steps: list[StepGroundTruth],
    true_positives: int,
    false_positives: int,
    false_negatives: int,
    true_negatives: int,
    rule_regression_failures: int,
    cost_per_incident_usd: float,
) -> EvaluationScorecard:
    if not baseline_steps or not replay_steps:
        raise ValueError("baseline_steps and replay_steps must be non-empty")

    stream_deltas = [
        s.stream_detected_at_s - s.started_at_s
        for s in replay_steps
        if s.stream_detected_at_s is not None and s.stream_detected_at_s >= s.started_at_s
    ]
    indexer_deltas = [
        s.indexer_detected_at_s - s.started_at_s
        for s in replay_steps
        if s.indexer_detected_at_s is not None and s.indexer_detected_at_s >= s.started_at_s
    ]
    mttr_deltas = [
        s.blocked_at_s - s.started_at_s
        for s in replay_steps
        if s.blocked_at_s is not None and s.blocked_at_s >= s.started_at_s
    ]
    enf_latencies = [
        s.enforcement_latency_ms
        for s in replay_steps
        if s.enforcement_latency_ms is not None and s.enforcement_latency_ms >= 0
    ]

    cov_before = _safe_div(
        sum(
            1
            for s in baseline_steps
            if s.stream_detected_at_s is not None or s.blocked_at_s is not None
        ),
        len(baseline_steps),
    )
    cov_after = _safe_div(
        sum(
            1
            for s in replay_steps
            if s.stream_detected_at_s is not None or s.blocked_at_s is not None
        ),
        len(replay_steps),
    )

    return EvaluationScorecard(
        scenario_id=scenario_id,
        mttd_stream_s=round(statistics.median(stream_deltas), 3) if stream_deltas else None,
        mttd_indexer_s=round(statistics.median(indexer_deltas), 3) if indexer_deltas else None,
        mttr_s=round(statistics.median(mttr_deltas), 3) if mttr_deltas else None,
        attack_coverage_before=cov_before,
        attack_coverage_after=cov_after,
        attack_coverage_delta=round(cov_after - cov_before, 4),
        precision=_safe_div(true_positives, true_positives + false_positives),
        recall=_safe_div(true_positives, true_positives + false_negatives),
        false_positive_rate=_safe_div(false_positives, false_positives + true_negatives),
        rule_regression_failures=rule_regression_failures,
        enforcement_latency_p50_ms=(
            round(statistics.median(enf_latencies), 2) if enf_latencies else None
        ),
        enforcement_latency_p95_ms=_p95(enf_latencies),
        cost_per_incident_usd=round(cost_per_incident_usd, 4),
    )
