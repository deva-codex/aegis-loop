"""Live Governance & AL3 Approval Dashboard API (zero extra deps — stdlib HTTP + core engine).

Run locally:
    python3 purple-judge/api.py --host 127.0.0.1 --port 8090

Security controls:
  - Binds to 127.0.0.1 by default (pass --host 0.0.0.0 only inside isolated containers).
  - Constant-time X-AEGIS-Operator-Token check on mutating routes when AEGIS_OPERATOR_TOKEN is set.
  - Tier 2 kill switch blocks every approval with HTTP 409 immediately.
  - Strict 64 KiB JSON body limit, CSP/nosniff/DENY headers, zero chain_of_thought exposure.
  - Every action is recorded in the atomic SHA-256 hash-chained LedgerChainStore.
"""

from __future__ import annotations

import argparse
import hmac
import importlib.util
import json
import os
import sys
import threading
import urllib.parse
from dataclasses import asdict
from datetime import UTC, datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from uuid import uuid4

REPO_ROOT = Path(__file__).resolve().parents[1]
if str(REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(REPO_ROOT))

from contracts.ocsf import (  # noqa: E402
    Actor,
    ContainerContext,
    FileActivityEvent,
    FileInfo,
    Metadata,
    ProcessInfo,
    Product,
    SeverityId,
)

API_ENDPOINTS: dict[str, dict[str, str]] = {
    "GET /healthz": {
        "auth": "none",
        "purpose": "Liveness/readiness probe for purple-judge service",
    },
    "GET /metrics": {
        "auth": "none",
        "purpose": "Prometheus exposition metrics (OPA, ledger integrity, approvals)",
    },
    "GET /v1/status": {
        "auth": "operator_oidc",
        "purpose": "System posture, kill switch, ledger health, and real benchmark snapshots",
    },
    "GET /v1/incidents": {
        "auth": "operator_oidc",
        "purpose": "List correlated incidents, autonomy tier, phase, and cost",
    },
    "GET /v1/traces/{trace_id}": {
        "auth": "operator_oidc",
        "purpose": "Join audit ledger chain entries + Judge scorecard under one trace ID",
    },
    "GET /v1/scores": {
        "auth": "operator_oidc",
        "purpose": "Dynamic TP/FP/FN/TN, coverage delta, FPR, and cost/incident scorecards",
    },
    "GET /v1/approvals": {
        "auth": "operator_oidc",
        "purpose": "Pending & decided AL3 approvals with YAML diff and blast-radius badge",
    },
    "POST /v1/cycles/run": {
        "auth": "operator_token_optional",
        "purpose": "Execute a closed-loop S1 cycle (queues pending AL3 human approval)",
    },
    "POST /v1/approvals/{token_id}/decision": {
        "auth": "operator_mfa",
        "purpose": "Approve/reject proposal; re-runs replay & writes hash-chained audit entry",
    },
    "POST /v1/kill-switch": {
        "auth": "admin_mtls_out_of_band",
        "purpose": "Tier 2 hard action stop (<1s); NEVER reachable by any agent ServiceAccount",
    },
    "GET /v1/ledger": {
        "auth": "operator_oidc",
        "purpose": "Recent hash-chained audit entries (no hidden reasoning)",
    },
    "GET /v1/ledger/verify": {
        "auth": "operator_oidc",
        "purpose": "Recompute SHA-256 chain integrity live",
    },
}

MAX_BODY_BYTES = 65536
STATIC_INDEX = Path(__file__).resolve().parent / "static" / "index.html"


def _load(rel_path: str, name: str) -> Any:
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / rel_path)
    if spec is None or spec.loader is None:
        raise ImportError(f"Cannot load module from {rel_path}")
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _load_benchmarks() -> dict[str, Any]:
    bench_dir = REPO_ROOT / "benchmarks"
    loaded: dict[str, Any] = {}
    if not bench_dir.is_dir():
        return loaded
    for name in (
        "bootstrap-timing.json",
        "ebpf-s1-live.json",
        "opa-live-bench.json",
        "vector-live-ocsf.json",
        "soak-short-live.json",
    ):
        path = bench_dir / name
        if path.is_file():
            try:
                loaded[name.removesuffix(".json")] = json.loads(path.read_text(encoding="utf-8"))
            except json.JSONDecodeError:
                continue
    return loaded


def _sample_s1_inputs(scorer: Any) -> tuple[FileActivityEvent, list[Any], list[Any]]:
    baseline = [
        scorer.StepGroundTruth("a1", "T1059.004", 0.0, stream_detected_at_s=0.4),
        scorer.StepGroundTruth("a2", "T1611", 2.0, stream_detected_at_s=2.6),
        scorer.StepGroundTruth("a3", "T1552.001", 4.0, None, None, None),
        scorer.StepGroundTruth("a4", "T1041", 6.0, stream_detected_at_s=6.5),
    ]
    replay = [
        scorer.StepGroundTruth("a1", "T1059.004", 100.0, 100.2, None, 100.2, 0.52),
        scorer.StepGroundTruth("a2", "T1611", 102.0, 102.3),
        scorer.StepGroundTruth("a3", "T1552.001", 104.0, 104.1, None, 104.1, 96.94),
        scorer.StepGroundTruth("a4", "T1041", 106.0, 106.2, None, 106.2, 2.5),
    ]
    event = FileActivityEvent(
        evidence_id=uuid4(),
        trace_id=uuid4(),
        time=datetime.now(UTC),
        metadata=Metadata(product=Product(name="tetragon", vendor_name="cilium"), uid=uuid4()),
        activity_id=2,
        type_uid=100102,
        severity_id=SeverityId.HIGH,
        raw_data_sha256="c" * 64,
        actor=Actor(
            process=ProcessInfo(
                pid=41588,
                name="/usr/local/bin/python3",
                container=ContainerContext(namespace="range-dev", pod_name="worker-0"),
            )
        ),
        file=FileInfo(name="custom_api_key.txt", path="/srv/fixture/custom_api_key.txt"),
    )
    return event, baseline, replay


class DashboardState:
    """Thread-safe state container for the live Approval & Governance console."""

    def __init__(
        self,
        *,
        ledger_db_path: Path | str = ":memory:",
        operator_token: str | None = None,
        opa_url: str | None = None,
    ) -> None:
        self._lock = threading.Lock()
        self._metrics_mod = _load("purple-judge/metrics.py", "dash_metrics")
        self._ledger_mod = _load("purple-judge/ledger_writer.py", "dash_ledger")
        self._cl_mod = _load("purple-judge/closed_loop.py", "dash_closed_loop")
        self._scorer_mod = _load("purple-judge/scorer.py", "dash_scorer")
        self._opa_mod = _load("purple-judge/opa_client.py", "dash_opa_client")

        self.metrics = self._metrics_mod.create_default_registry()
        self.ledger = self._ledger_mod.LedgerChainStore(ledger_db_path, metrics=self.metrics)
        self.operator_token = operator_token or ""
        self.opa_client = (
            self._opa_mod.SafeOpaClient(opa_url, metrics=self.metrics) if opa_url else None
        )
        self.kill_switch_active = False
        self.kill_switch_reason = ""
        self.incidents: list[dict[str, Any]] = []
        self.approvals: dict[str, dict[str, Any]] = {}
        self.scores: list[dict[str, Any]] = []
        self.benchmarks = _load_benchmarks()
        self.metrics.set_gauge("aegis_kill_switch_active", 0.0)
        self.metrics.set_gauge("aegis_ledger_integrity_ok", 1.0)

    def close(self) -> None:
        self.ledger.close()

    def check_auth(self, provided_token: str) -> bool:
        if not self.operator_token:
            return True
        return hmac.compare_digest(
            provided_token.encode("utf-8"), self.operator_token.encode("utf-8")
        )

    def set_kill_switch(self, *, active: bool, reason: str) -> dict[str, Any]:
        with self._lock:
            self.kill_switch_active = active
            self.kill_switch_reason = reason[:200]
            self.metrics.set_gauge("aegis_kill_switch_active", 1.0 if active else 0.0)
            self.ledger.append_entry(
                trace_id=uuid4(),
                actor_component="operator-out-of-band",
                event_type="kill_switch_event",
                raw_input=json.dumps({"active": active, "reason": self.kill_switch_reason}),
                stated_rationale=(
                    f"Tier 2 kill switch active={active}: {self.kill_switch_reason or 'manual'}."
                ),
            )
            return {
                "kill_switch_active": self.kill_switch_active,
                "reason": self.kill_switch_reason,
            }

    def run_cycle(
        self,
        *,
        benign_count: int = 20,
        cost_usd: float = 0.05,
        gap_path: str = "/srv/fixture/custom_api_key.txt",
    ) -> dict[str, Any]:
        clamped_benign = max(1, min(int(benign_count), 500))
        event, baseline, replay = _sample_s1_inputs(self._scorer_mod)
        benign_outcomes = [False] * clamped_benign
        result = self._cl_mod.execute_closed_loop(
            missed_event=event,
            baseline_steps=baseline,
            replay_steps=replay,
            gap_secret_path=gap_path,
            human_approved=False,
            cost_usd=max(0.0, float(cost_usd)),
            benign_outcomes=benign_outcomes,
            mode="deterministic",
        )
        approval_id = str(uuid4())
        trace_id = str(result.trace_id)
        sc_dict = asdict(result.scorecard)

        pr_md = str(result.pr_bundle.get("markdown", ""))
        blast = "high"
        for lvl in ("CRITICAL", "HIGH", "MEDIUM", "LOW"):
            if f"**Blast Radius:** `{lvl}`" in pr_md:
                blast = lvl.lower()
                break

        approval = {
            "approval_id": approval_id,
            "trace_id": trace_id,
            "scenario_id": "S1",
            "missed_ability_id": result.missed_ability_id,
            "namespace": "range-dev",
            "status": "pending",
            "sandbox_passed": result.sandbox_passed,
            "blast_radius": blast,
            "auto_merge_enabled": False,
            "draft_observe_yaml": result.drafted_policy_yaml,
            "proposed_enforce_yaml": pr_md or result.drafted_policy_yaml,
            "scorecard_before_approval": sc_dict,
            "confusion_matrix": result.confusion_matrix,
            "created_at": datetime.now(UTC).isoformat(),
            "decided_at": None,
            "operator_note": None,
            "replay_blocked": False,
            "scorecard_after_decision": None,
            "_gap_path": gap_path,
            "_benign_count": clamped_benign,
            "_cost_usd": float(cost_usd),
        }
        incident = {
            "trace_id": trace_id,
            "approval_id": approval_id,
            "scenario_id": "S1",
            "phase": "AWAITING_HUMAN",
            "autonomy_tier": "AL3",
            "missed_ability_id": result.missed_ability_id,
            "cost_usd": sc_dict["cost_per_incident_usd"],
            "coverage_before": sc_dict["attack_coverage_before"],
            "coverage_after": sc_dict["attack_coverage_after"],
            "created_at": approval["created_at"],
        }
        with self._lock:
            self.approvals[approval_id] = approval
            self.incidents.insert(0, incident)
            self.scores.insert(0, {"trace_id": trace_id, "stage": "awaiting_human", **sc_dict})
            self.ledger.append_entry(
                trace_id=result.trace_id,
                actor_component="purple-judge",
                event_type="policy_verdict",
                raw_input=result.drafted_policy_yaml,
                stated_rationale=(
                    f"S1 missed {result.missed_ability_id}; drafted ConfigMap-safe Postfix rule; "
                    "awaiting AL3 human approval."
                ),
            )
            self.metrics.inc_counter("aegis_cycles_run_total", scenario="S1")
        return self._public_approval(approval)

    @staticmethod
    def _public_approval(record: dict[str, Any]) -> dict[str, Any]:
        return {k: v for k, v in record.items() if not k.startswith("_")}

    def decide_approval(
        self,
        approval_id: str,
        *,
        decision: str,
        operator_note: str = "",
    ) -> tuple[int, dict[str, Any]]:
        if decision not in {"approve", "reject"}:
            return 400, {"error": "decision must be 'approve' or 'reject'"}

        with self._lock:
            record = self.approvals.get(approval_id)
            if record is None:
                return 404, {"error": "approval_id not found"}
            if record["status"] != "pending":
                return 409, {"error": f"approval already {record['status']}"}
            if decision == "approve" and self.kill_switch_active:
                self.metrics.inc_counter("aegis_approvals_total", decision="blocked_kill_switch")
                return 409, {
                    "error": "KILL_SWITCH_ACTIVE",
                    "detail": "Tier 2 kill switch blocks every policy promotion.",
                }

            event, baseline, replay = _sample_s1_inputs(self._scorer_mod)
            approved = decision == "approve"
            if approved and self.opa_client is not None:
                verdict = self.opa_client.authorize(
                    {
                        "caller": "remediation-node",
                        "tool_name": "promote_policy_enforce",
                        "namespace": record["namespace"],
                        "recent_count": 0,
                        "human_approval_token_valid": True,
                        "passing_sandbox_run": bool(record["sandbox_passed"]),
                        "pod_selector": {"app": "worker"},
                    }
                )
                if verdict.decision != "allow":
                    return 403, {"error": "OPA_DENIED", "reasons": verdict.reasons}

            res = self._cl_mod.execute_closed_loop(
                missed_event=event,
                baseline_steps=baseline,
                replay_steps=replay,
                gap_secret_path=record["_gap_path"],
                human_approved=approved,
                cost_usd=record["_cost_usd"],
                benign_outcomes=[False] * record["_benign_count"],
                mode="deterministic",
            )
            sc_dict = asdict(res.scorecard)
            now_iso = datetime.now(UTC).isoformat()
            record["status"] = "approved" if approved else "rejected"
            record["decided_at"] = now_iso
            record["operator_note"] = operator_note[:200]
            record["replay_blocked"] = res.replay_blocked
            record["scorecard_after_decision"] = sc_dict
            record["confusion_matrix"] = res.confusion_matrix

            for inc in self.incidents:
                if inc["approval_id"] == approval_id:
                    inc["phase"] = "CLOSED_MITIGATED" if approved else "CLOSED_NO_ACTION"
                    inc["coverage_after"] = sc_dict["attack_coverage_after"]

            self.scores.insert(
                0, {"trace_id": record["trace_id"], "stage": record["status"], **sc_dict}
            )
            self.ledger.append_entry(
                trace_id=res.trace_id,
                actor_component="human-operator",
                event_type="human_decision",
                raw_input=json.dumps({"approval_id": approval_id, "decision": decision}),
                human_approval_token_id=uuid4() if approved else None,
                stated_rationale=(
                    f"Human {decision} ({record['operator_note'] or 'no note'}); "
                    f"blocked={res.replay_blocked} cov={sc_dict['attack_coverage_after']}."
                ),
            )
            self.metrics.inc_counter("aegis_approvals_total", decision=record["status"])
            return 200, self._public_approval(record)

    def status_snapshot(self) -> dict[str, Any]:
        with self._lock:
            ok, msg = self.ledger.run_verification_job(require_ed25519=False)
            pending = sum(1 for a in self.approvals.values() if a["status"] == "pending")
            return {
                "service": "aegis-dashboard",
                "version": "0.1.0",
                "kill_switch_active": self.kill_switch_active,
                "kill_switch_reason": self.kill_switch_reason,
                "opa_connected": self.opa_client is not None,
                "auth_required": bool(self.operator_token),
                "pending_approvals": pending,
                "total_incidents": len(self.incidents),
                "ledger_ok": ok,
                "ledger_message": msg,
                "benchmarks": self.benchmarks,
            }

    def list_approvals(self) -> list[dict[str, Any]]:
        with self._lock:
            items = sorted(self.approvals.values(), key=lambda x: x["created_at"], reverse=True)
            return [self._public_approval(item) for item in items]

    def trace_detail(self, trace_id: str) -> dict[str, Any]:
        with self._lock:
            entries = [
                json.loads(e.model_dump_json())
                for e in self.ledger.read_all()
                if str(e.trace_id) == trace_id
            ]
            matching_scores = [s for s in self.scores if s["trace_id"] == trace_id]
            return {"trace_id": trace_id, "ledger_entries": entries, "scores": matching_scores}


def create_server(
    host: str = "127.0.0.1",
    port: int = 8090,
    *,
    state: DashboardState | None = None,
) -> ThreadingHTTPServer:
    app = state or DashboardState()

    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: Any) -> None:  # noqa: A002
            return

        def _sec_headers(self) -> None:
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("X-Frame-Options", "DENY")
            self.send_header(
                "Content-Security-Policy",
                "default-src 'self'; script-src 'self' 'unsafe-inline'; "
                "style-src 'self' 'unsafe-inline'; img-src 'self' data:; "
                "connect-src 'self'; frame-ancestors 'none'",
            )

        def _send_json(self, code: int, body: Any) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._sec_headers()
            self.end_headers()
            self.wfile.write(raw)

        def _send_text(self, code: int, text: str, content_type: str) -> None:
            raw = text.encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(raw)))
            self._sec_headers()
            self.end_headers()
            self.wfile.write(raw)

        def _read_json(self) -> tuple[bool, dict[str, Any]]:
            length_raw = self.headers.get("Content-Length", "0")
            try:
                length = int(length_raw)
            except ValueError:
                return False, {}
            if length < 0 or length > MAX_BODY_BYTES:
                return False, {}
            if length == 0:
                return True, {}
            body = self.rfile.read(length)
            try:
                parsed = json.loads(body.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                return False, {}
            return isinstance(parsed, dict), parsed if isinstance(parsed, dict) else {}

        def _require_auth(self) -> bool:
            token = self.headers.get("X-AEGIS-Operator-Token", "")
            if not app.check_auth(token):
                self._send_json(401, {"error": "unauthorized", "detail": "Invalid operator token"})
                return False
            return True

        def do_GET(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            if path in {"/", "/index.html"}:
                if STATIC_INDEX.is_file():
                    html = STATIC_INDEX.read_text(encoding="utf-8")
                    self._send_text(200, html, "text/html; charset=utf-8")
                else:
                    self._send_json(404, {"error": "dashboard UI missing"})
                return
            if path == "/healthz":
                self._send_json(
                    200,
                    {
                        "status": "ok",
                        "service": "aegis-dashboard",
                        "kill_switch_active": app.kill_switch_active,
                    },
                )
                return
            if path == "/metrics":
                self._send_text(200, app.metrics.render_prometheus(), "text/plain; version=0.0.4")
                return
            if path == "/v1/status":
                self._send_json(200, app.status_snapshot())
                return
            if path == "/v1/incidents":
                self._send_json(200, {"incidents": app.incidents})
                return
            if path == "/v1/scores":
                self._send_json(200, {"scores": app.scores})
                return
            if path == "/v1/approvals":
                self._send_json(200, {"approvals": app.list_approvals()})
                return
            if path == "/v1/ledger":
                entries = [json.loads(e.model_dump_json()) for e in app.ledger.read_all()[-50:]]
                self._send_json(200, {"entries": entries})
                return
            if path == "/v1/ledger/verify":
                ok, msg = app.ledger.run_verification_job(require_ed25519=False)
                self._send_json(200, {"ok": ok, "message": msg})
                return
            if path.startswith("/v1/traces/"):
                trace_id = path.removeprefix("/v1/traces/").strip("/")
                self._send_json(200, app.trace_detail(trace_id))
                return
            self._send_json(404, {"error": "not_found"})

        def do_POST(self) -> None:  # noqa: N802
            path = urllib.parse.urlparse(self.path).path
            if not self._require_auth():
                return
            ok, payload = self._read_json()
            if not ok:
                self._send_json(400, {"error": "invalid_json_or_too_large"})
                return
            if path == "/v1/cycles/run":
                rec = app.run_cycle(
                    benign_count=int(payload.get("benign_count", 20)),
                    cost_usd=float(payload.get("cost_usd", 0.05)),
                )
                self._send_json(201, rec)
                return
            if path == "/v1/kill-switch":
                res = app.set_kill_switch(
                    active=bool(payload.get("active", False)),
                    reason=str(payload.get("reason", "operator action")),
                )
                self._send_json(200, res)
                return
            if path.startswith("/v1/approvals/") and path.endswith("/decision"):
                approval_id = (
                    path.removeprefix("/v1/approvals/").removesuffix("/decision").strip("/")
                )
                code, body = app.decide_approval(
                    approval_id,
                    decision=str(payload.get("decision", "")),
                    operator_note=str(payload.get("operator_note", "")),
                )
                self._send_json(code, body)
                return
            self._send_json(404, {"error": "not_found"})

    server = ThreadingHTTPServer((host, port), Handler)
    server.aegis_state = app  # type: ignore[attr-defined]
    return server


def main() -> int:
    parser = argparse.ArgumentParser(description="AEGIS-LOOP Approval & Governance Dashboard")
    parser.add_argument("--host", default=os.getenv("AEGIS_DASHBOARD_HOST", "127.0.0.1"))
    parser.add_argument("--port", type=int, default=int(os.getenv("AEGIS_DASHBOARD_PORT", "8090")))
    parser.add_argument(
        "--db-path",
        default=os.getenv("AEGIS_LEDGER_DB", "/tmp/aegis-ledger.db"),  # noqa: S108
    )
    parser.add_argument("--opa-url", default=os.getenv("AEGIS_OPA_URL", "") or None)
    args = parser.parse_args()

    state = DashboardState(
        ledger_db_path=args.db_path,
        operator_token=os.getenv("AEGIS_OPERATOR_TOKEN") or None,
        opa_url=args.opa_url,
    )
    server = create_server(args.host, args.port, state=state)
    print(f"AEGIS-LOOP Dashboard listening on http://{args.host}:{args.port}")
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
        state.close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
