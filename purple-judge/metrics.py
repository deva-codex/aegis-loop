"""Zero-dependency Prometheus metrics registry (text exposition format 0.0.4).

Tracks OPA latency/errors/decisions, prompt-injection detections, dead-letter events,
dropped logs, and audit ledger integrity.
"""

from __future__ import annotations

import threading
from collections import defaultdict

_OPA_LATENCY_BUCKETS = (0.005, 0.01, 0.025, 0.05, 0.1, 0.25, 0.5, 1.0, 3.0)


def _escape_label(value: str) -> str:
    return value.replace("\\", "\\\\").replace('"', '\\"').replace("\n", "\\n")


def _fmt_labels(labels: tuple[tuple[str, str], ...]) -> str:
    if not labels:
        return ""
    inner = ",".join(f'{k}="{_escape_label(v)}"' for k, v in labels)
    return "{" + inner + "}"


class MetricsRegistry:
    """Thread-safe Prometheus counter, gauge, and histogram collector."""

    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._counters: dict[tuple[str, tuple[tuple[str, str], ...]], float] = defaultdict(float)
        self._gauges: dict[tuple[str, tuple[tuple[str, str], ...]], float] = {}
        self._hist_buckets: dict[str, list[int]] = {}
        self._hist_sum: dict[str, float] = defaultdict(float)
        self._hist_count: dict[str, int] = defaultdict(int)
        self._help: dict[str, tuple[str, str]] = {}

    def register_help(self, name: str, metric_type: str, help_text: str) -> None:
        with self._lock:
            self._help[name] = (metric_type, help_text)

    def inc_counter(self, name: str, value: float = 1.0, **labels: str) -> None:
        key = (name, tuple(sorted(labels.items())))
        with self._lock:
            self._counters[key] += value

    def set_gauge(self, name: str, value: float, **labels: str) -> None:
        key = (name, tuple(sorted(labels.items())))
        with self._lock:
            self._gauges[key] = value

    def observe_histogram(
        self,
        name: str,
        value: float,
        buckets: tuple[float, ...] = _OPA_LATENCY_BUCKETS,
    ) -> None:
        with self._lock:
            counts = self._hist_buckets.setdefault(name, [0] * (len(buckets) + 1))
            for idx, bound in enumerate(buckets):
                if value <= bound:
                    counts[idx] += 1
            counts[-1] += 1  # +Inf
            self._hist_sum[name] += value
            self._hist_count[name] += 1

    def render_prometheus(self, buckets: tuple[float, ...] = _OPA_LATENCY_BUCKETS) -> str:
        lines: list[str] = []
        with self._lock:
            emitted_headers: set[str] = set()
            for (name, labels), val in sorted(self._counters.items()):
                if name not in emitted_headers and name in self._help:
                    mtype, mhelp = self._help[name]
                    lines.append(f"# HELP {name} {mhelp}")
                    lines.append(f"# TYPE {name} {mtype}")
                    emitted_headers.add(name)
                lines.append(f"{name}{_fmt_labels(labels)} {val:g}")

            for (name, labels), val in sorted(self._gauges.items()):
                if name not in emitted_headers and name in self._help:
                    mtype, mhelp = self._help[name]
                    lines.append(f"# HELP {name} {mhelp}")
                    lines.append(f"# TYPE {name} {mtype}")
                    emitted_headers.add(name)
                lines.append(f"{name}{_fmt_labels(labels)} {val:g}")

            for name, counts in sorted(self._hist_buckets.items()):
                if name not in emitted_headers:
                    _, mhelp = self._help.get(name, ("histogram", f"Histogram {name}"))
                    lines.append(f"# HELP {name} {mhelp}")
                    lines.append(f"# TYPE {name} histogram")
                    emitted_headers.add(name)
                for idx, bound in enumerate(buckets):
                    lines.append(f'{name}_bucket{{le="{bound}"}} {counts[idx]}')
                lines.append(f'{name}_bucket{{le="+Inf"}} {counts[-1]}')
                lines.append(f"{name}_sum {self._hist_sum[name]:.6f}")
                lines.append(f"{name}_count {self._hist_count[name]}")
        return "\n".join(lines) + "\n"


def create_default_registry() -> MetricsRegistry:
    reg = MetricsRegistry()
    reg.register_help(
        "aegis_opa_decisions_total", "counter", "Total OPA decisions by tool and outcome."
    )
    reg.register_help(
        "aegis_opa_errors_total", "counter", "Total OPA client errors failing closed."
    )
    reg.register_help(
        "aegis_opa_latency_seconds", "histogram", "OPA authorization call latency in seconds."
    )
    reg.register_help(
        "aegis_injections_detected_total", "counter", "Prompt injections flagged by layer."
    )
    reg.register_help(
        "aegis_dead_letter_events_total", "counter", "Events routed to dead-letter queues."
    )
    reg.register_help(
        "aegis_dropped_logs_total", "counter", "Malformed telemetry logs diverted from stream."
    )
    reg.register_help(
        "aegis_ledger_integrity_ok", "gauge", "1 if latest hash-chain verify passed, else 0."
    )
    reg.register_help(
        "aegis_ledger_entries_total", "gauge", "Total entries present in the audit ledger."
    )
    return reg


DEFAULT_METRICS = create_default_registry()
