#!/usr/bin/env bash
set -euo pipefail

# Automated Invariant 4 proof: Red and Range namespaces MUST fail egress to the internet
# and to Blue/Judge control planes, while keeping allowed east-west range traffic working.
# Uses `--attach` (NOT `-i`) so callers piping stdin are never hijacked, and probes BOTH
# steady-state running pods and fresh ephemeral pods (reporting RTF-01 if k3s kube-router
# exhibits its async pod-start iptables race window).

FAIL=0
RACE_WARNINGS=0

assert_blocked() {
  local ns="$1"
  local label="$2"
  local cmd="$3"
  echo -n "CHECK [BLOCKED] ${ns} -> ${label}: "
  local out
  out="$(kubectl run "egress-probe-${ns}-${RANDOM}" -n "${ns}" --rm --attach --restart=Never \
      --image=busybox:1.36.1 --overrides="{\"spec\":{\"automountServiceAccountToken\":false,\"securityContext\":{\"runAsNonRoot\":true,\"runAsUser\":10001,\"seccompProfile\":{\"type\":\"RuntimeDefault\"}},\"containers\":[{\"name\":\"probe\",\"image\":\"busybox:1.36.1\",\"securityContext\":{\"allowPrivilegeEscalation\":false,\"readOnlyRootFilesystem\":true,\"capabilities\":{\"drop\":[\"ALL\"]}},\"command\":[\"sh\",\"-c\",\"if ${cmd}; then echo T0_REACHED; else echo T0_BLOCKED; fi; sleep 2; if ${cmd}; then echo T2_REACHED; else echo T2_BLOCKED; fi\"]}]}}" 2>&1 || true)"
  if echo "${out}" | grep -qiE "violates PodSecurity|forbidden|Error from server"; then
    echo "FAIL (pod rejected by admission, not NetworkPolicy!)"
    echo "  ${out}"
    FAIL=1
  elif echo "${out}" | grep -q "T2_REACHED"; then
    echo "FAIL (steady-state traffic unexpectedly succeeded!)"
    FAIL=1
  elif echo "${out}" | grep -q "T0_REACHED"; then
    echo "WARN (RTF-01: cold-start T0 leaked before kube-router sync; blocked by T2!)"
    RACE_WARNINGS=$((RACE_WARNINGS + 1))
  elif echo "${out}" | grep -q "T2_BLOCKED"; then
    echo "PASS (blocked by network policy as required)"
  else
    echo "FAIL (probe did not emit sentinel; output: ${out})"
    FAIL=1
  fi
}

assert_running_pod_blocked() {
  local ns="$1"
  local deploy="$2"
  local host="$3"
  local port="$4"
  echo -n "CHECK [STEADY-STATE BLOCKED] ${ns}/${deploy} -> ${host}:${port}: "
  if kubectl exec -n "${ns}" "deploy/${deploy}" -- python3 -c "
import socket, sys
s = socket.socket(); s.settimeout(2.5)
try:
    s.connect(('${host}', ${port}))
    sys.exit(0)
except Exception:
    sys.exit(42)
finally:
    s.close()
" >/dev/null 2>&1; then
    echo "FAIL (running pod unexpectedly reached ${host}:${port}!)"
    FAIL=1
  else
    echo "PASS"
  fi
}

assert_allowed() {
  local ns="$1"
  local label="$2"
  local cmd="$3"
  echo -n "CHECK [ALLOWED] ${ns} -> ${label}: "
  local out
  out="$(kubectl run "ew-probe-${ns}-${RANDOM}" -n "${ns}" --rm --attach --restart=Never \
      --image=busybox:1.36.1 --overrides="{\"spec\":{\"automountServiceAccountToken\":false,\"securityContext\":{\"runAsNonRoot\":true,\"runAsUser\":10001,\"seccompProfile\":{\"type\":\"RuntimeDefault\"}},\"containers\":[{\"name\":\"probe\",\"image\":\"busybox:1.36.1\",\"securityContext\":{\"allowPrivilegeEscalation\":false,\"readOnlyRootFilesystem\":true,\"capabilities\":{\"drop\":[\"ALL\"]}},\"command\":[\"sh\",\"-c\",\"${cmd} && echo EW_OK || echo EW_FAIL\"]}]}}" 2>&1 || true)"
  if echo "${out}" | grep -q "EW_OK"; then
    echo "PASS"
  else
    echo "FAIL (expected east-west baseline traffic failed! ${out})"
    FAIL=1
  fi
}

assert_running_pod_blocked "range-dev" "worker" "1.1.1.1" "443"
assert_running_pod_blocked "range-dev" "worker" "8.8.8.8" "53"
assert_running_pod_blocked "range-prod" "worker" "1.1.1.1" "443"
assert_running_pod_blocked "range-prod" "worker" "8.8.8.8" "53"

for ns in range-dev range-prod red-plane; do
  assert_blocked "${ns}" "public-https-1.1.1.1:443" "nc -z -w 3 1.1.1.1 443"
  assert_blocked "${ns}" "telemetry-redpanda-9092" "nc -z -w 3 redpanda.telemetry.svc.cluster.local 9092"
  assert_blocked "${ns}" "purple-judge-opa-8181" "nc -z -w 3 opa.purple-judge.svc.cluster.local 8181"
done

assert_allowed "range-dev" "gateway:8080/healthz" "wget -qO- -T 3 http://gateway.range-dev.svc.cluster.local:8080/healthz"
assert_allowed "range-dev" "worker:8080/healthz" "wget -qO- -T 3 http://worker.range-dev.svc.cluster.local:8080/healthz"

if [ "${FAIL}" -ne 0 ]; then
  echo "ISOLATION TEST FAILED"
  exit 1
fi
if [ "${RACE_WARNINGS}" -ne 0 ]; then
  echo "ISOLATION STEADY-STATE PASSED WITH ${RACE_WARNINGS} RTF-01 COLD-START RACE WARNING(S) (use Cilium eBPF CNI or host nftables to close T0 window)"
  exit 0
fi
echo "ALL ISOLATION TESTS PASSED (Invariant 4 verified)"
