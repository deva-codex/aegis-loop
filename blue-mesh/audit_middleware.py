"""Audit middleware & secret scrubber enforcing Invariants 6 & 7 + OTel GenAI v0.1.0."""

from __future__ import annotations

import hashlib
import re
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

from contracts.audit import (
    GENESIS_HASH,
    AuditEntry,
    AuditEventType,
    PolicyVerdict,
    create_audit_entry,
    verify_hash_chain,
)

_SECRET_PATTERNS = (
    re.compile(r"sk-[a-zA-Z0-9_-]{12,}"),
    re.compile(r"Bearer\s+[a-zA-Z0-9._-]{16,}", re.IGNORECASE),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"AIza[0-9A-Za-z_-]{20,}"),
)


def scrub_secrets(text: str) -> str:
    """Redact API keys and bearer tokens before emitting MLflow/OTel spans."""
    cleaned = text
    for pat in _SECRET_PATTERNS:
        cleaned = pat.sub("[REDACTED]", cleaned)
    return cleaned


def build_otel_genai_attrs(
    *,
    provider: str,
    model_id: str,
    input_tokens: int,
    output_tokens: int,
    cost_usd: float,
    trace_id: UUID,
    prompt_version: str,
) -> dict[str, Any]:
    """Emit Development-status OTel GenAI v0.1.0 semantic convention attributes."""
    return {
        "gen_ai.system": provider,
        "gen_ai.request.model": model_id,
        "gen_ai.usage.input_tokens": input_tokens,
        "gen_ai.usage.output_tokens": output_tokens,
        "aegis.trace_id": str(trace_id),
        "aegis.prompt_version": prompt_version,
        "aegis.cost_usd": cost_usd,
    }


class InMemoryAuditMiddleware:
    """Hash-chained append-only audit sink (backed by PostgreSQL INSERT-only DB in prod)."""

    def __init__(self) -> None:
        self._entries: list[AuditEntry] = []

    def record(
        self,
        *,
        trace_id: UUID,
        actor_component: str,
        event_type: AuditEventType,
        raw_input: str,
        stated_rationale: str,
        evidence_ids: list[UUID] | None = None,
        model_id: str | None = None,
        model_version: str | None = None,
        prompt_version: str | None = None,
        tool_name: str | None = None,
        policy_verdict: PolicyVerdict | None = None,
        human_approval_token_id: UUID | None = None,
    ) -> AuditEntry:
        prev = self._entries[-1].entry_hash if self._entries else GENESIS_HASH
        entry = create_audit_entry(
            sequence_no=len(self._entries),
            trace_id=trace_id,
            timestamp=datetime.now(UTC),
            actor_component=actor_component,
            event_type=event_type,
            input_sha256=hashlib.sha256(raw_input.encode("utf-8")).hexdigest(),
            evidence_ids=evidence_ids,
            model_id=model_id,
            model_version=model_version,
            prompt_version=prompt_version,
            tool_name=tool_name,
            policy_verdict=policy_verdict,
            human_approval_token_id=human_approval_token_id,
            stated_rationale=scrub_secrets(stated_rationale)[:280],
            prev_hash=prev,
        )
        self._entries.append(entry)
        return entry

    @property
    def entries(self) -> tuple[AuditEntry, ...]:
        return tuple(self._entries)

    def verify(self) -> tuple[bool, str]:
        return verify_hash_chain(self._entries)
