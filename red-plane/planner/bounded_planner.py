"""Bounded Red planner: selects ONLY reviewed, enabled ability UUIDs using STIX FTS5 hits.

Never emits free-form shell commands. Newly drafted abilities stay enabled=false until
a human reviewer signs them off.
"""

from __future__ import annotations

from dataclasses import dataclass
from pathlib import Path
from uuid import UUID

import yaml

from contracts.mcp_tools import TriggerCalderaOperationInput


@dataclass(frozen=True)
class ReviewedAbility:
    ability_id: UUID
    name: str
    attack_id: str
    tactic: str
    enabled: bool
    reviewed_by: str


def load_reviewed_library(abilities_dir: Path) -> dict[UUID, ReviewedAbility]:
    library: dict[UUID, ReviewedAbility] = {}
    for path in sorted(abilities_dir.glob("*.yml")):
        doc = yaml.safe_load(path.read_text(encoding="utf-8"))
        if not isinstance(doc, dict):
            continue
        ability = ReviewedAbility(
            ability_id=UUID(str(doc["id"])),
            name=str(doc["name"]),
            attack_id=str(doc["technique"]["attack_id"]),
            tactic=str(doc["tactic"]),
            enabled=bool(doc.get("enabled", False)),
            reviewed_by=str(doc.get("reviewed_by", "")),
        )
        library[ability.ability_id] = ability
    return library


def build_operation_request(
    *,
    trace_id: UUID,
    scenario_path: Path,
    library: dict[UUID, ReviewedAbility],
    mode: str = "emulate",
    human_approval_token_id: UUID | None = None,
) -> TriggerCalderaOperationInput:
    """Build a strictly typed TriggerCalderaOperationInput from a scenario manifest."""
    scenario = yaml.safe_load(scenario_path.read_text(encoding="utf-8"))
    selected_ids: list[UUID] = []
    for stage in sorted(scenario["stages"], key=lambda s: int(s["order"])):
        aid = UUID(str(stage["ability_id"]))
        ability = library.get(aid)
        if ability is None:
            raise ValueError(f"Ability {aid} not present in reviewed library")
        if not ability.enabled or not ability.reviewed_by:
            raise ValueError(f"Ability {aid} is disabled or lacks human review")
        selected_ids.append(aid)

    return TriggerCalderaOperationInput(
        trace_id=trace_id,
        scenario_id=scenario["scenario_id"],
        ability_ids=selected_ids,
        target_namespace=scenario["target_namespace"],
        mode=mode,  # type: ignore[arg-type]
        human_approval_token_id=human_approval_token_id,
    )
