"""Phase 6 tests: STIX integrity, ability library, bounded planner, caldera-mcp OPA gate."""

from __future__ import annotations

import hashlib
import importlib.util
import sys
from pathlib import Path
from uuid import uuid4

import pytest

from contracts.audit import PolicyVerdict

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load(rel_path: str, name: str):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


class _StubOpa:
    def __init__(self, decision: str, reasons: list[str] | None = None) -> None:
        self._decision = decision
        self._reasons = reasons or []

    def authorize(self, _payload: dict[str, object], *, trace_id: object = None) -> PolicyVerdict:
        return PolicyVerdict(
            decision=self._decision,  # type: ignore[arg-type]
            policy_version="v0.1.0",
            rule_ids=self._reasons,
            reasons=self._reasons,
        )


def test_stix_retriever_pins_sha256_and_searches() -> None:
    stix_mod = _load("red-plane/stix/retriever.py", "stix_ret")
    bundle_path = REPO_ROOT / "red-plane/stix/sample_bundle.json"
    good_sha = hashlib.sha256(bundle_path.read_bytes()).hexdigest()

    ret = stix_mod.StixRetriever(":memory:")
    with pytest.raises(ValueError, match="integrity check failed"):
        ret.ingest_pinned_bundle(bundle_path, "0" * 64)

    count = ret.ingest_pinned_bundle(bundle_path, good_sha)
    assert count == 6
    hits = ret.search(technique_id="T1552.001")
    assert len(hits) == 1
    assert hits[0].bundle_sha256 == good_sha
    assert len(ret.search(keyword="namespace")) >= 1


def test_reviewed_abilities_and_three_scenarios_build_valid_requests() -> None:
    planner = _load("red-plane/planner/bounded_planner.py", "red_planner")
    lib = planner.load_reviewed_library(REPO_ROOT / "red-plane/abilities")
    assert len(lib) == 8

    for scenario_file in sorted((REPO_ROOT / "red-plane/scenarios").glob("*.yaml")):
        req = planner.build_operation_request(
            trace_id=uuid4(),
            scenario_path=scenario_file,
            library=lib,
        )
        assert len(req.ability_ids) >= 1


def test_bounded_planner_rejects_unreviewed_or_disabled_ability(tmp_path: Path) -> None:
    planner = _load("red-plane/planner/bounded_planner.py", "red_planner_neg")
    ability_yaml = tmp_path / "draft.yml"
    ability_yaml.write_text(
        "id: 99999999-9999-4999-a999-999999999999\nname: Draft\ntactic: execution\n"
        "technique:\n  attack_id: T1059.004\nenabled: false\nreviewed_by: ''\n",
        encoding="utf-8",
    )
    scenario_yaml = tmp_path / "sc.yaml"
    scenario_yaml.write_text(
        "scenario_id: S1\ntarget_namespace: range-dev\nstages:\n"
        "  - order: 1\n    ability_id: '99999999-9999-4999-a999-999999999999'\n",
        encoding="utf-8",
    )
    lib = planner.load_reviewed_library(tmp_path)
    with pytest.raises(ValueError, match="disabled or lacks human review"):
        planner.build_operation_request(trace_id=uuid4(), scenario_path=scenario_yaml, library=lib)


def test_caldera_mcp_enforces_sha_allowlist_and_opa_gate() -> None:
    cmcp = _load("mcp-servers/caldera_mcp.py", "caldera_mcp_mod")
    opa_mod = _load("purple-judge/opa_client.py", "caldera_mcp_opa")
    rl = opa_mod.AtomicRateLimiter(":memory:")

    out = cmcp.trigger_caldera_operation_impl(
        {
            "trace_id": str(uuid4()),
            "scenario_id": "S1",
            "ability_ids": ["00000000-0000-4000-a000-000000000103"],
            "target_namespace": "range-dev",
            "mode": "emulate",
        },
        dry_run=True,
        opa_client=_StubOpa("allow"),
        rate_limiter=rl,
    )
    assert out.status == "started"

    with pytest.raises(PermissionError, match="SHA-256 allowlist"):
        cmcp.trigger_caldera_operation_impl(
            {
                "trace_id": str(uuid4()),
                "scenario_id": "S1",
                "ability_ids": ["99999999-9999-4999-a999-999999999999"],
                "target_namespace": "range-dev",
            },
            dry_run=True,
            opa_client=_StubOpa("allow"),
            rate_limiter=rl,
        )

    with pytest.raises(PermissionError, match="KILL_SWITCH_ACTIVE"):
        cmcp.trigger_caldera_operation_impl(
            {
                "trace_id": str(uuid4()),
                "scenario_id": "S1",
                "ability_ids": ["00000000-0000-4000-a000-000000000103"],
                "target_namespace": "range-dev",
            },
            dry_run=True,
            opa_client=_StubOpa("deny", ["KILL_SWITCH_ACTIVE"]),
            rate_limiter=rl,
        )
    rl.close()
