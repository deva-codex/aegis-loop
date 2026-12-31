"""End-to-end HTTP tests for the AL3 Approval & Governance Dashboard API."""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_api():  # type: ignore[no-untyped-def]
    name = "aegis_dashboard_api_test"
    if name in sys.modules:
        return sys.modules[name]
    spec = importlib.util.spec_from_file_location(name, REPO_ROOT / "purple-judge/api.py")
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def _req(  # type: ignore[no-untyped-def]
    url: str,
    method: str = "GET",
    body: dict[str, object] | None = None,
    headers: dict[str, str] | None = None,
):
    data = json.dumps(body).encode("utf-8") if body is not None else None
    hdr = {"Content-Type": "application/json", **(headers or {})}
    req = urllib.request.Request(url, data=data, headers=hdr, method=method)  # noqa: S310
    try:
        with urllib.request.urlopen(req, timeout=5) as resp:  # noqa: S310
            return resp.status, dict(resp.headers), resp.read().decode("utf-8")
    except urllib.error.HTTPError as err:
        return err.code, dict(err.headers), err.read().decode("utf-8")


def test_dashboard_full_approval_kill_switch_auth_and_ledger(tmp_path: Path) -> None:
    api = _load_api()
    state = api.DashboardState(
        ledger_db_path=tmp_path / "dash_ledger.db",
        operator_token="test-op-secret-123",
    )
    server = api.create_server("127.0.0.1", 0, state=state)
    port = server.server_address[1]
    base = f"http://127.0.0.1:{port}"
    t = threading.Thread(target=server.serve_forever, daemon=True)
    t.start()
    auth = {"X-AEGIS-Operator-Token": "test-op-secret-123"}

    try:
        # 1. HTML UI + strict security headers
        code, hdrs, html = _req(f"{base}/")
        assert code == 200 and "AEGIS-LOOP" in html
        assert "X-Frame-Options" in hdrs and hdrs["X-Frame-Options"] == "DENY"
        assert hdrs["X-Content-Type-Options"] == "nosniff"
        assert "Content-Security-Policy" in hdrs

        # 2. Mutating route without valid token -> 401
        code, _, _ = _req(f"{base}/v1/cycles/run", method="POST", body={})
        assert code == 401

        # 3. Trigger S1 cycle -> creates pending AL3 approval with Postfix rule
        code, _, raw = _req(
            f"{base}/v1/cycles/run", method="POST", body={"benign_count": 12}, headers=auth
        )
        assert code == 201
        created = json.loads(raw)
        aid = created["approval_id"]
        assert created["status"] == "pending"
        assert created["replay_blocked"] is False
        assert 'operator: "Postfix"' in created["draft_observe_yaml"]
        assert created["confusion_matrix"] == {"tp": 3, "fp": 0, "fn": 1, "tn": 12}

        # 4. Kill switch active -> blocks approval with 409
        code, _, _ = _req(
            f"{base}/v1/kill-switch",
            method="POST",
            body={"active": True, "reason": "test stop"},
            headers=auth,
        )
        assert code == 200
        code, _, raw = _req(
            f"{base}/v1/approvals/{aid}/decision",
            method="POST",
            body={"decision": "approve"},
            headers=auth,
        )
        assert code == 409 and "KILL_SWITCH_ACTIVE" in raw

        # 5. Clear kill switch -> approve succeeds & blocks replay in scorecard
        code, _, _ = _req(
            f"{base}/v1/kill-switch", method="POST", body={"active": False}, headers=auth
        )
        assert code == 200
        code, _, raw = _req(
            f"{base}/v1/approvals/{aid}/decision",
            method="POST",
            body={"decision": "approve", "operator_note": "verified live"},
            headers=auth,
        )
        assert code == 200
        done = json.loads(raw)
        assert done["status"] == "approved"
        assert done["replay_blocked"] is True
        assert done["confusion_matrix"] == {"tp": 4, "fp": 0, "fn": 0, "tn": 12}

        # 6. Double-approval rejected -> 409
        code, _, _ = _req(
            f"{base}/v1/approvals/{aid}/decision",
            method="POST",
            body={"decision": "reject"},
            headers=auth,
        )
        assert code == 409

        # 7. Ledger chain valid & Prometheus metrics exposed
        code, _, raw = _req(f"{base}/v1/ledger/verify")
        assert code == 200 and json.loads(raw)["ok"] is True
        code, _, prom = _req(f"{base}/metrics")
        assert code == 200 and "aegis_ledger_integrity_ok 1" in prom
    finally:
        server.shutdown()
        server.server_close()
        state.close()
