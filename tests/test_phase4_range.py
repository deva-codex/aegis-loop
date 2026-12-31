"""Phase 4 unit + static manifest tests (target API, loadgen, NetPol, audit, Helm)."""

from __future__ import annotations

import importlib.util
import json
import sys
import threading
import urllib.error
import urllib.request
from pathlib import Path

import yaml

REPO_ROOT = Path(__file__).resolve().parents[1]


def _load_module(path: Path, name: str):  # type: ignore[no-untyped-def]
    spec = importlib.util.spec_from_file_location(name, path)
    assert spec is not None and spec.loader is not None
    mod = importlib.util.module_from_spec(spec)
    sys.modules[name] = mod
    spec.loader.exec_module(mod)
    return mod


def test_target_worker_fixture_read_and_traversal_block(tmp_path: Path, monkeypatch) -> None:  # type: ignore[no-untyped-def]
    secret_file = tmp_path / "custom_api_key.txt"
    secret_file.write_text("SYNTHETIC_KEY", encoding="utf-8")
    monkeypatch.setenv("SERVICE_ROLE", "worker")
    monkeypatch.setenv("AEGIS_RANGE_ALLOW_FIXTURE_READ", "true")
    monkeypatch.setenv("FIXTURE_ROOT", str(tmp_path))

    mod = _load_module(REPO_ROOT / "cyber-range/apps/target_api.py", "target_api_worker_test")
    server = mod.ThreadingHTTPServer(("127.0.0.1", 0), mod.RangeHandler)
    port = server.server_address[1]
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        with urllib.request.urlopen(
            f"http://127.0.0.1:{port}/internal/config-check?file=custom_api_key.txt", timeout=2
        ) as resp:
            payload = json.loads(resp.read().decode("utf-8"))
            assert resp.status == 200
            assert payload["preview"] == "SYNTHETIC_KEY"

        try:
            urllib.request.urlopen(
                f"http://127.0.0.1:{port}/internal/config-check?file=../../etc/passwd", timeout=2
            )
            raise AssertionError("Expected 403 on traversal")
        except urllib.error.HTTPError as err:
            assert err.code == 403
    finally:
        server.shutdown()
        server.server_close()


def test_benign_loadgen_route_picker_deterministic() -> None:
    mod = _load_module(REPO_ROOT / "cyber-range/loadgen/benign_loadgen.py", "benign_loadgen_test")
    import random

    r1 = [mod._pick_route(random.Random(42)) for _ in range(10)]  # noqa: S311
    r2 = [mod._pick_route(random.Random(42)) for _ in range(10)]  # noqa: S311
    assert r1 == r2
    assert all(r.startswith("/") for r in r1)


def test_network_policies_include_default_deny_all_for_range_and_red() -> None:
    text = (REPO_ROOT / "cyber-range/k8s/network-isolation.yaml").read_text("utf-8")
    docs = list(yaml.safe_load_all(text))
    deny_ns = {
        doc["metadata"]["namespace"]
        for doc in docs
        if doc
        and doc.get("kind") == "NetworkPolicy"
        and doc["metadata"]["name"] == "default-deny-all"
        and set(doc["spec"]["policyTypes"]) == {"Ingress", "Egress"}
        and doc["spec"]["podSelector"] == {}
    }
    assert {"range-dev", "range-prod", "red-plane"} == deny_ns


def test_range_workloads_have_no_privileged_or_latest_tags() -> None:
    text = (REPO_ROOT / "cyber-range/k8s/range-workloads.yaml").read_text("utf-8")
    docs = list(yaml.safe_load_all(text))
    for doc in docs:
        if not doc or doc.get("kind") != "Deployment":
            continue
        containers = doc["spec"]["template"]["spec"]["containers"]
        for c in containers:
            assert ":latest" not in c["image"]
            sc = c.get("securityContext", {})
            assert sc.get("privileged", False) is False
            assert sc.get("allowPrivilegeEscalation") is False


def test_audit_policy_logs_secrets_and_tracingpolicies() -> None:
    policy = yaml.safe_load((REPO_ROOT / "infra/k3s/audit-policy.yaml").read_text("utf-8"))
    logged_resources = set()
    for rule in policy["rules"]:
        if rule["level"] != "None":
            for res in rule.get("resources", []):
                logged_resources.update(res.get("resources", []))
    assert "secrets" in logged_resources
    assert "tracingpolicies" in logged_resources
    assert "pods/exec" in logged_resources
