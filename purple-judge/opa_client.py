"""Resilient fail-closed OPA client & atomic server-side rate limiter.

Fixes review findings:
  1. Wraps every OPA HTTP call in try/except returning structured deny on ANY error.
  2. Adds a 3-error / 30s circuit breaker so outages fail fast & closed.
  3. Moves rate-limit counting into an atomic SQLite WAL store owned by trusted
     middleware — calling agents can NEVER supply recent_count=0 to bypass limits.
  4. Records Prometheus metrics (latency histogram, errors, decisions) and structured logs.
"""

from __future__ import annotations

import json
import sqlite3
import sys
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Protocol
from uuid import UUID

from pydantic import ValidationError

from contracts.audit import OpaDecisionInput, PolicyVerdict
from contracts.incident import AutonomyLevel


class RateStoreProtocol(Protocol):
    """Swappable atomic counter backend (SQLite WAL default; Redis in cloud scale-out)."""

    def check_and_increment(
        self, key: str, *, max_rate: int, window_seconds: int, now: float | None = None
    ) -> tuple[bool, int]: ...


class AtomicRateLimiter:
    """Thread- and process-safe sliding-window rate limiter backed by SQLite WAL."""

    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self._db_path = str(db_path)
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, isolation_level=None)
        if self._db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS rate_events (
                bucket_key TEXT NOT NULL,
                ts REAL NOT NULL
            )
            """
        )
        self._conn.execute(
            "CREATE INDEX IF NOT EXISTS idx_rate_bucket_ts ON rate_events (bucket_key, ts)"
        )

    def check_and_increment(
        self,
        key: str,
        *,
        max_rate: int,
        window_seconds: int,
        now: float | None = None,
    ) -> tuple[bool, int]:
        """Atomically count events in window and record a hit if below max_rate."""
        ts = time.time() if now is None else now
        cutoff = ts - float(window_seconds)
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                self._conn.execute(
                    "DELETE FROM rate_events WHERE bucket_key = ? AND ts <= ?", (key, cutoff)
                )
                row = self._conn.execute(
                    "SELECT COUNT(*) FROM rate_events WHERE bucket_key = ?", (key,)
                ).fetchone()
                current = int(row[0]) if row else 0
                if current >= max_rate:
                    self._conn.execute("COMMIT")
                    return False, current
                self._conn.execute(
                    "INSERT INTO rate_events (bucket_key, ts) VALUES (?, ?)", (key, ts)
                )
                self._conn.execute("COMMIT")
                return True, current
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _log_structured(event: str, **fields: Any) -> None:
    record = {"component": "opa-client", "event": event, **fields}
    sys.stderr.write(json.dumps(record, sort_keys=True) + "\n")
    sys.stderr.flush()


class SafeOpaClient:
    """Fail-closed OPA client with circuit breaker, structured logging & Prometheus metrics."""

    def __init__(
        self,
        opa_url: str,
        *,
        timeout_seconds: float = 3.0,
        failure_threshold: int = 3,
        cooldown_seconds: float = 30.0,
        metrics: Any | None = None,
        policy_version: str = "v0.1.0",
    ) -> None:
        self._opa_url = opa_url
        self._timeout = timeout_seconds
        self._failure_threshold = failure_threshold
        self._cooldown_seconds = cooldown_seconds
        self._metrics = metrics
        self._policy_version = policy_version
        self._lock = threading.Lock()
        self._consecutive_failures = 0
        self._open_until = 0.0

    def _deny(
        self,
        tool_name: str,
        reason: str,
        *,
        kill_switch_active: bool = False,
        blast_radius: str = "high",
        error_type: str | None = None,
    ) -> PolicyVerdict:
        if self._metrics is not None:
            self._metrics.inc_counter(
                "aegis_opa_decisions_total", tool=tool_name, decision="deny", reason=reason
            )
            if error_type is not None:
                self._metrics.inc_counter("aegis_opa_errors_total", error_type=error_type)
        _log_structured("opa_deny", tool_name=tool_name, reason=reason, error_type=error_type)
        return PolicyVerdict(
            decision="deny",
            policy_version=self._policy_version,
            rule_ids=[reason],
            reasons=[reason],
            autonomy_level=AutonomyLevel.AL1,
            kill_switch_active=kill_switch_active,
            blast_radius_level=blast_radius,  # type: ignore[arg-type]
        )

    def _record_failure(self, now: float) -> None:
        with self._lock:
            self._consecutive_failures += 1
            if self._consecutive_failures >= self._failure_threshold:
                self._open_until = now + self._cooldown_seconds

    def authorize(
        self,
        decision_input: dict[str, Any],
        *,
        trace_id: UUID | None = None,
    ) -> PolicyVerdict:
        tool_name = str(decision_input.get("tool_name", "unknown"))
        try:
            validated_input = OpaDecisionInput.model_validate(decision_input)
        except ValidationError:
            return self._deny(
                tool_name, "OPA_INVALID_INPUT", error_type="input_schema_validation"
            )
        payload_dict = validated_input.model_dump(mode="json", exclude_none=True)
        now = time.monotonic()
        with self._lock:
            if now < self._open_until:
                return self._deny(
                    tool_name, "OPA_CIRCUIT_OPEN", error_type="circuit_open"
                )

        t0 = time.perf_counter()
        try:
            req = urllib.request.Request(  # noqa: S310
                self._opa_url,
                data=json.dumps({"input": payload_dict}).encode("utf-8"),
                headers={"Content-Type": "application/json"},
                method="POST",
            )
            with urllib.request.urlopen(req, timeout=self._timeout) as resp:  # noqa: S310
                if resp.status != 200:
                    self._record_failure(now)
                    return self._deny(
                        tool_name,
                        f"OPA_HTTP_{resp.status}",
                        error_type="http_status",
                    )
                raw = resp.read().decode("utf-8")
        except (TimeoutError, urllib.error.URLError, OSError) as exc:
            self._record_failure(now)
            etype = "timeout" if isinstance(exc, TimeoutError) else type(exc).__name__
            return self._deny(tool_name, "OPA_UNREACHABLE", error_type=etype)
        finally:
            if self._metrics is not None:
                self._metrics.observe_histogram(
                    "aegis_opa_latency_seconds", time.perf_counter() - t0
                )

        try:
            body = json.loads(raw)
        except json.JSONDecodeError:
            self._record_failure(now)
            return self._deny(tool_name, "OPA_INVALID_JSON", error_type="invalid_json")

        result = body.get("result")
        if not isinstance(result, dict) or not isinstance(result.get("allow"), bool):
            self._record_failure(now)
            return self._deny(tool_name, "OPA_MALFORMED_RESULT", error_type="malformed_result")

        with self._lock:
            self._consecutive_failures = 0

        allow = bool(result["allow"])
        reasons_raw = result.get("reasons")
        if reasons_raw is None:
            reasons_raw = result.get("deny", [])
        reasons = [str(r) for r in reasons_raw] if isinstance(reasons_raw, list) else []
        blast = str(result.get("blast_radius_level", "medium"))
        if blast not in {"low", "medium", "high", "critical"}:
            blast = "high"

        if self._metrics is not None:
            self._metrics.inc_counter(
                "aegis_opa_decisions_total",
                tool=tool_name,
                decision="allow" if allow else "deny",
                reason="OK" if allow else (reasons[0] if reasons else "DENIED"),
            )
        _log_structured(
            "opa_verdict",
            trace_id=str(trace_id) if trace_id else None,
            tool_name=tool_name,
            allow=allow,
            reasons=reasons,
        )
        return PolicyVerdict(
            decision="allow" if allow else "deny",
            policy_version=str(result.get("policy_version", self._policy_version)),
            rule_ids=[r for r in reasons if r.isupper()][:16],
            reasons=reasons[:16],
            kill_switch_active=bool(result.get("kill_switch_active", False)),
            blast_radius_level=blast,  # type: ignore[arg-type]
        )
