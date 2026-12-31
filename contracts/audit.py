"""Tamper-evident, hash-chained audit ledger contracts (Invariants 6 & 7).

Audit decisions and rationales, not hidden chain-of-thought reasoning.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Sequence
from datetime import datetime
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from contracts.incident import AutonomyLevel, SafeIdentifier, Sha256Hex

GENESIS_HASH = "0" * 64


class StrictAuditModel(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class PolicyVerdict(StrictAuditModel):
    decision: Literal["allow", "deny"]
    policy_version: SafeIdentifier
    rule_ids: list[SafeIdentifier] = Field(default_factory=list, max_length=16)
    reasons: list[str] = Field(default_factory=list, max_length=16)
    autonomy_level: AutonomyLevel | None = None
    kill_switch_active: bool = False
    blast_radius_level: Literal["low", "medium", "high", "critical"] = "low"


class OpaDecisionInput(StrictAuditModel):
    """Strict input contract matching purple-judge/policies/aegis_gate.rego."""

    caller: SafeIdentifier
    tool_name: SafeIdentifier
    namespace: SafeIdentifier | None = None
    recent_count: int | None = Field(default=None, ge=0, le=100000)
    ttl_seconds: int | None = Field(default=None, ge=0, le=86400)
    human_approval_token_valid: bool = False
    passing_sandbox_run: bool = False
    pod_selector: dict[str, str] = Field(default_factory=dict, max_length=16)
    action_mode: str | None = Field(default=None, max_length=32)
    enabled: bool | None = None
    mode: str | None = Field(default=None, max_length=32)
    reason: str | None = Field(default=None, max_length=64)
    auto_rollback_count: int | None = Field(default=None, ge=0, le=100)


AuditEventType = Literal[
    "telemetry_ingested",
    "triage_completed",
    "model_call",
    "tool_request",
    "policy_verdict",
    "sandbox_validation",
    "human_decision",
    "action_executed",
    "action_rolled_back",
    "judge_score",
    "kill_switch_event",
]


class AuditEntry(StrictAuditModel):
    """Single append-only record in PostgreSQL `ledger` database."""

    sequence_no: int = Field(ge=0)
    trace_id: UUID
    timestamp: datetime
    actor_component: SafeIdentifier
    event_type: AuditEventType
    input_sha256: Sha256Hex
    evidence_ids: list[UUID] = Field(default_factory=list, max_length=64)
    model_id: SafeIdentifier | None = None
    model_version: SafeIdentifier | None = None
    prompt_version: SafeIdentifier | None = None
    tool_name: SafeIdentifier | None = None
    policy_verdict: PolicyVerdict | None = None
    human_approval_token_id: UUID | None = None
    stated_rationale: str = Field(max_length=280)
    prev_hash: Sha256Hex
    entry_hash: Sha256Hex


class LedgerCheckpoint(StrictAuditModel):
    """Periodic detached Ed25519 checkpoint signed by out-of-band ledger-writer."""

    checkpoint_id: UUID
    up_to_seq: int = Field(ge=0)
    tip_hash: Sha256Hex
    created_at: datetime
    signer_key_id: SafeIdentifier
    ed25519_signature_b64: str = Field(min_length=16, max_length=256)


def compute_entry_hash(entry: AuditEntry) -> str:
    """Compute canonical SHA-256 over all entry fields excluding `entry_hash`."""
    payload = entry.model_dump(mode="json", exclude={"entry_hash"})
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def create_audit_entry(
    *,
    sequence_no: int,
    trace_id: UUID,
    timestamp: datetime,
    actor_component: str,
    event_type: AuditEventType,
    input_sha256: str,
    stated_rationale: str,
    prev_hash: str = GENESIS_HASH,
    evidence_ids: list[UUID] | None = None,
    model_id: str | None = None,
    model_version: str | None = None,
    prompt_version: str | None = None,
    tool_name: str | None = None,
    policy_verdict: PolicyVerdict | None = None,
    human_approval_token_id: UUID | None = None,
) -> AuditEntry:
    """Construct an AuditEntry and populate its deterministic SHA-256 entry_hash."""
    placeholder = AuditEntry(
        sequence_no=sequence_no,
        trace_id=trace_id,
        timestamp=timestamp,
        actor_component=actor_component,
        event_type=event_type,
        input_sha256=input_sha256,
        evidence_ids=evidence_ids or [],
        model_id=model_id,
        model_version=model_version,
        prompt_version=prompt_version,
        tool_name=tool_name,
        policy_verdict=policy_verdict,
        human_approval_token_id=human_approval_token_id,
        stated_rationale=stated_rationale,
        prev_hash=prev_hash,
        entry_hash=GENESIS_HASH,
    )
    return placeholder.model_copy(update={"entry_hash": compute_entry_hash(placeholder)})


def verify_hash_chain(entries: Sequence[AuditEntry]) -> tuple[bool, str]:
    """Verify sequence continuity, prev_hash links, and per-entry SHA-256 integrity."""
    if not entries:
        return True, "empty chain valid"
    expected_prev = GENESIS_HASH
    for idx, entry in enumerate(entries):
        if entry.sequence_no != idx:
            return False, f"sequence gap at index {idx}: got {entry.sequence_no}"
        if entry.prev_hash != expected_prev:
            return False, f"prev_hash mismatch at seq {idx}"
        recomputed = compute_entry_hash(entry)
        if entry.entry_hash != recomputed:
            return False, f"entry_hash tamper detected at seq {idx}"
        expected_prev = entry.entry_hash
    return True, f"chain valid ({len(entries)} entries)"
