"""Swappable architectural interfaces (Protocols) for longevity & vendor neutrality."""

from __future__ import annotations

from collections.abc import AsyncIterator
from dataclasses import dataclass
from typing import Any, Literal, Protocol
from uuid import UUID

from contracts.audit import PolicyVerdict
from contracts.ocsf import OCSFEvent


@dataclass(frozen=True, slots=True)
class ModelRequest:
    tier: Literal["triage", "frontier"]
    system_prompt: str
    user_payload: str
    max_input_tokens: int
    max_output_tokens: int
    prompt_version: str
    trace_id: UUID
    cache_system_prompt: bool = True


@dataclass(frozen=True, slots=True)
class ModelResponse:
    content: str
    model_id: str
    model_version: str
    input_tokens: int
    output_tokens: int
    cost_usd: float
    latency_ms: float


class ModelRouterProtocol(Protocol):
    """Unified adapter over official vendor SDKs or optional local Ollama."""

    async def invoke(self, request: ModelRequest) -> ModelResponse: ...


class EventBusProtocol(Protocol):
    """Kafka wire-protocol abstraction (Redpanda default / Kafka KRaft alt)."""

    async def publish(self, topic: str, key: str, payload: bytes) -> None: ...
    def subscribe(self, topic: str, group_id: str) -> AsyncIterator[bytes]: ...


class SIEMStoreProtocol(Protocol):
    """SIEM abstraction (Wazuh 5.0.0 OpenSearch 3 default)."""

    async def search_events(
        self, filters: dict[str, Any], window_minutes: int, max_rows: int
    ) -> list[OCSFEvent]: ...

    async def get_event_by_evidence_id(self, evidence_id: UUID) -> OCSFEvent | None: ...


class PolicyEngineProtocol(Protocol):
    """Out-of-process deterministic policy gate (OPA v1.23.3 default)."""

    async def authorize(self, decision_input: dict[str, Any]) -> PolicyVerdict: ...


class OrchestratorProtocol(Protocol):
    """Stateful cyclical workflow engine (LangGraph 1.3.6 default)."""

    async def run_incident(self, incident_id: UUID) -> str: ...
