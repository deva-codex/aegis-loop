"""Deterministic benign traffic generator for baseline false-positive measurement."""

from __future__ import annotations

import argparse
import json
import os
import random
import statistics
import time
import urllib.error
import urllib.request
from dataclasses import dataclass

BENIGN_ROUTES = (
    ("/healthz", 0.30),
    ("/api/orders", 0.40),
    ("/api/search?q=quarterly-report", 0.15),
    ("/api/search?q=invoice-2026", 0.15),
)


@dataclass
class LoadSummary:
    total_requests: int
    ok_2xx: int
    errors: int
    p50_ms: float
    p95_ms: float
    p99_ms: float


def _pick_route(rng: random.Random) -> str:
    roll = rng.random()
    acc = 0.0
    for route, weight in BENIGN_ROUTES:
        acc += weight
        if roll <= acc:
            return route
    return "/healthz"


def _percentile(sorted_vals: list[float], pct: float) -> float:
    if not sorted_vals:
        return 0.0
    idx = min(len(sorted_vals) - 1, int(round((pct / 100.0) * (len(sorted_vals) - 1))))
    return round(sorted_vals[idx], 2)


def run_load(
    targets: list[str],
    duration_seconds: int,
    rps: float,
    seed: int = 42,
) -> LoadSummary:
    rng = random.Random(seed)  # noqa: S311
    interval = 1.0 / max(rps, 0.1)
    end_at = time.monotonic() + duration_seconds
    latencies: list[float] = []
    ok_count = 0
    err_count = 0

    while time.monotonic() < end_at:
        base = rng.choice(targets).rstrip("/")
        route = _pick_route(rng)
        req = urllib.request.Request(  # noqa: S310
            f"{base}{route}",
            headers={"User-Agent": "aegis-benign-loadgen/0.1.0"},
        )
        t0 = time.perf_counter()
        try:
            with urllib.request.urlopen(req, timeout=2.0) as resp:  # noqa: S310
                resp.read()
                if 200 <= resp.status < 300:
                    ok_count += 1
                else:
                    err_count += 1
        except (urllib.error.URLError, TimeoutError):
            err_count += 1
        latencies.append((time.perf_counter() - t0) * 1000.0)
        time.sleep(interval)

    latencies.sort()
    return LoadSummary(
        total_requests=ok_count + err_count,
        ok_2xx=ok_count,
        errors=err_count,
        p50_ms=round(statistics.median(latencies), 2) if latencies else 0.0,
        p95_ms=_percentile(latencies, 95.0),
        p99_ms=_percentile(latencies, 99.0),
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="AEGIS-LOOP benign traffic generator")
    parser.add_argument(
        "--targets",
        default=os.getenv(
            "LOADGEN_TARGETS",
            "http://gateway.range-dev.svc.cluster.local:8080,"
            "http://gateway.range-prod.svc.cluster.local:8080",
        ),
    )
    parser.add_argument("--duration", type=int, default=int(os.getenv("LOADGEN_DURATION_S", "60")))
    parser.add_argument("--rps", type=float, default=float(os.getenv("LOADGEN_RPS", "2.0")))
    parser.add_argument("--seed", type=int, default=42)
    parser.add_argument("--loop", action="store_true", help="Run continuously emitting summaries")
    args = parser.parse_args()

    targets = [t.strip() for t in args.targets.split(",") if t.strip()]
    while True:
        summary = run_load(targets, args.duration, args.rps, seed=args.seed)
        print(json.dumps(summary.__dict__, sort_keys=True), flush=True)
        if not args.loop:
            break


if __name__ == "__main__":
    main()
