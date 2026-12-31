"""Thin native ModelRouter adapter (ADR-004 — NO LiteLLM dependency).

Features:
  - Allowlisted provider base URLs (anti-ASI04)
  - Prompt-caching hook on static system prompts
  - Per-incident ($0.50) & monthly ($27.00 kill-switch) hard budget caps
  - Token-bucket rate limiter (60 calls/h) + 60s alert coalescing priority queue
  - 3-error / 5-minute circuit breaker degrading cleanly to deterministic fallback
"""

from __future__ import annotations

import hashlib
import heapq
import time
from collections import deque
from collections.abc import Callable
from dataclasses import dataclass, field
from typing import Literal
from uuid import UUID

from contracts.interfaces import ModelRequest, ModelResponse

ALLOWED_BASE_URLS = frozenset(
    {
        "https://api.anthropic.com",
        "https://api.openai.com",
        "https://generativelanguage.googleapis.com",
        "http://127.0.0.1:11434",
    }
)


class BudgetExceededError(RuntimeError):
    """Raised when per-incident or monthly kill-switch budget would be crossed."""


class CircuitOpenError(RuntimeError):
    """Raised when upstream model provider circuit breaker is open."""


class RateLimitError(RuntimeError):
    """Raised when hourly call cap is exceeded."""


@dataclass(frozen=True)
class TierConfig:
    model_id: str
    base_url: str
    input_per_1m_usd: float
    cached_input_per_1m_usd: float
    output_per_1m_usd: float
    max_input_tokens: int
    max_output_tokens: int


@dataclass(order=True)
class QueuedIncident:
    priority: int  # 1=P1 critical (eBPF kill/escape), 2=P2 high, 3=P3 low
    enqueued_at: float
    dedupe_key: str = field(compare=False)
    incident_id: UUID = field(compare=False)


class AlertPriorityQueue:
    """Coalescing priority queue protecting the $30/mo budget from alert floods (ASI08)."""

    def __init__(self, dedupe_window_seconds: float = 60.0) -> None:
        self._window = dedupe_window_seconds
        self._heap: list[QueuedIncident] = []
        self._recent: dict[str, float] = {}

    def push(
        self,
        *,
        priority: int,
        namespace: str,
        pod_template: str,
        rule_id: str,
        technique_id: str,
        incident_id: UUID,
        now: float | None = None,
    ) -> bool:
        ts = time.monotonic() if now is None else now
        key = f"{namespace}:{pod_template}:{rule_id}:{technique_id}"
        last = self._recent.get(key)
        if last is not None and (ts - last) < self._window:
            return False  # Coalesced duplicate within 60s window
        self._recent[key] = ts
        heapq.heappush(
            self._heap,
            QueuedIncident(
                priority=max(1, min(priority, 3)),
                enqueued_at=ts,
                dedupe_key=key,
                incident_id=incident_id,
            ),
        )
        return True

    def pop(self) -> QueuedIncident | None:
        return heapq.heappop(self._heap) if self._heap else None

    def __len__(self) -> int:
        return len(self._heap)


ProviderCallable = Callable[[ModelRequest, TierConfig], ModelResponse]


class ModelRouter:
    """Unified, budget-enforcing, circuit-breaking model adapter."""

    def __init__(
        self,
        *,
        tiers: dict[str, TierConfig],
        provider_fn: ProviderCallable,
        monthly_kill_switch_usd: float = 27.00,
        per_incident_cap_usd: float = 0.50,
        max_calls_per_hour: int = 60,
        failure_threshold: int = 3,
        cooldown_seconds: float = 300.0,
    ) -> None:
        for tier_name, cfg in tiers.items():
            if cfg.base_url not in ALLOWED_BASE_URLS:
                raise ValueError(
                    f"Disallowed base_url '{cfg.base_url}' for tier '{tier_name}' (anti-ASI04)"
                )
        self._tiers = tiers
        self._provider_fn = provider_fn
        self._monthly_kill_switch_usd = monthly_kill_switch_usd
        self._per_incident_cap_usd = per_incident_cap_usd
        self._max_calls_per_hour = max_calls_per_hour
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds

        self.month_to_date_usd = 0.0
        self._incident_spend: dict[UUID, float] = {}
        self._call_timestamps: deque[float] = deque()
        self._consecutive_failures = 0
        self._breaker_open_until = 0.0
        self._cached_prompt_hashes: set[str] = set()

    def estimate_cost(
        self,
        tier: TierConfig,
        *,
        input_tokens: int,
        output_tokens: int,
        system_prompt_cached: bool,
    ) -> float:
        in_rate = tier.cached_input_per_1m_usd if system_prompt_cached else tier.input_per_1m_usd
        in_cost = (input_tokens / 1_000_000.0) * in_rate
        out_cost = (output_tokens / 1_000_000.0) * tier.output_per_1m_usd
        return round(in_cost + out_cost, 6)

    async def invoke(self, request: ModelRequest) -> ModelResponse:
        now = time.monotonic()
        if now < self._breaker_open_until:
            raise CircuitOpenError("Provider circuit breaker is open; degrading to AL1 fallback")

        while self._call_timestamps and (now - self._call_timestamps[0]) > 3600.0:
            self._call_timestamps.popleft()
        if len(self._call_timestamps) >= self._max_calls_per_hour:
            raise RateLimitError(f"Hourly model call cap ({self._max_calls_per_hour}) reached")

        tier = self._tiers[request.tier]
        in_tokens = min(request.max_input_tokens, tier.max_input_tokens)
        out_tokens = min(request.max_output_tokens, tier.max_output_tokens)
        prompt_hash = hashlib.sha256(request.system_prompt.encode("utf-8")).hexdigest()
        is_cached = request.cache_system_prompt and prompt_hash in self._cached_prompt_hashes
        est_cost = self.estimate_cost(
            tier,
            input_tokens=in_tokens,
            output_tokens=out_tokens,
            system_prompt_cached=is_cached,
        )

        inc_spent = self._incident_spend.get(request.trace_id, 0.0)
        if inc_spent + est_cost > self._per_incident_cap_usd:
            raise BudgetExceededError(
                f"Per-incident cap (${self._per_incident_cap_usd:.2f}) would be exceeded"
            )
        if self.month_to_date_usd + est_cost >= self._monthly_kill_switch_usd:
            raise BudgetExceededError(
                f"Monthly kill-switch (${self._monthly_kill_switch_usd:.2f}) reached"
            )

        try:
            response = self._provider_fn(request, tier)
        except Exception:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self._failure_threshold:
                self._breaker_open_until = now + self._cooldown_seconds
            raise

        self._consecutive_failures = 0
        self._cached_prompt_hashes.add(prompt_hash)
        self._call_timestamps.append(now)
        self.month_to_date_usd = round(self.month_to_date_usd + response.cost_usd, 6)
        self._incident_spend[request.trace_id] = round(inc_spent + response.cost_usd, 6)
        return response

    def incident_cost(self, trace_id: UUID) -> float:
        return self._incident_spend.get(trace_id, 0.0)

    def tier_of(self, name: Literal["triage", "frontier"]) -> TierConfig:
        return self._tiers[name]
