#!/usr/bin/env bash
set -euo pipefail

# Scales down blue-mesh and red-plane while keeping eBPF sensors and ledger intact.
echo "[kill-switch] Scaling down blue-mesh and red-plane..."
kubectl scale deployment -n blue-mesh --all --replicas=0 || true
kubectl scale deployment -n red-plane --all --replicas=0 || true

if [ "${1:-}" = "--rollback-quarantine" ]; then
  echo "[kill-switch] Removing managed quarantine NetworkPolicies..."
  kubectl delete networkpolicy -n range-dev -l aegis.loop/managed=true || true
  kubectl delete networkpolicy -n range-prod -l aegis.loop/managed=true || true
fi

echo "[kill-switch] Done. eBPF detection and enforcement remain active:"
kubectl get ds -n kube-system tetragon -o wide || true
kubectl get ds -n telemetry falco -o wide || true
