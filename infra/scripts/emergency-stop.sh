#!/usr/bin/env bash
set -euo pipefail

# Tier 3 Kill Switch (ADR-011): Stops Blue & Red planes in < 10s.
# Leaves Tetragon, Falco, Wazuh, and the immutable audit ledger INTACT (Invariant 3).
echo "[TIER-3 KILL SWITCH] Scaling down blue-mesh and red-plane..."
kubectl scale deployment -n blue-mesh --all --replicas=0 || true
kubectl scale deployment -n red-plane --all --replicas=0 || true

if [ "${1:-}" = "--rollback-quarantine" ]; then
  echo "[TIER-3 KILL SWITCH] Removing aegis.loop/managed=true quarantine NetworkPolicies..."
  kubectl delete networkpolicy -n range-dev -l aegis.loop/managed=true || true
  kubectl delete networkpolicy -n range-prod -l aegis.loop/managed=true || true
fi

echo "[TIER-3 KILL SWITCH] Active. Deterministic eBPF detection & enforcement remain running:"
kubectl get ds -n kube-system tetragon -o wide || true
kubectl get ds -n telemetry falco -o wide || true
