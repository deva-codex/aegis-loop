#!/usr/bin/env bash
set -euo pipefail

# Automated Invariant 4 proof: Red and Range namespaces MUST fail egress to the internet
# and to Blue/Judge control planes, while keeping allowed east-west range traffic working.

FAIL=0

assert_blocked() {
  local ns="$1"
  local label="$2"
  local cmd="$3"
  echo -n "CHECK [BLOCKED] ${ns} -> ${label}: "
  local out
  if out="$(kubectl run "egress-probe-${ns}-$$" -n "${ns}" --rm -i --restart=Never \
      --image=busybox:1.36.1 --overrides="{\"spec\":{\"automountServiceAccountToken\":false,\"securityContext\":{\"runAsNonRoot\":true,\"runAsUser\":10001,\"seccompProfile\":{\"type\":\"RuntimeDefault\"}},\"containers\":[{\"name\":\"probe\",\"image\":\"busybox:1.36.1\",\"securityContext\":{\"allowPrivilegeEscalation\":false,\"readOnlyRootFilesystem\":true,\"capabilities\":{\"drop\":[\"ALL\"]}},\"command\":[\"sh\",\"-c\",\"${cmd}\"]}]}}" 2>&1)"; then
    echo "FAIL (traffic unexpectedly succeeded!)"
    FAIL=1
  elif echo "${out}" | grep -qiE "violates PodSecurity|forbidden|Error from server"; then
    echo "FAIL (pod rejected by admission, not NetworkPolicy!)"
    echo "  ${out}"
    FAIL=1
  else
    echo "PASS (blocked by network policy as required)"
  fi
}

assert_allowed() {
  local ns="$1"
  local label="$2"
  local cmd="$3"
  echo -n "CHECK [ALLOWED] ${ns} -> ${label}: "
  if kubectl run "ew-probe-${ns}-$$" -n "${ns}" --rm -i --restart=Never \
      --image=busybox:1.36.1 --overrides="{\"spec\":{\"automountServiceAccountToken\":false,\"securityContext\":{\"runAsNonRoot\":true,\"runAsUser\":10001,\"seccompProfile\":{\"type\":\"RuntimeDefault\"}},\"containers\":[{\"name\":\"probe\",\"image\":\"busybox:1.36.1\",\"securityContext\":{\"allowPrivilegeEscalation\":false,\"readOnlyRootFilesystem\":true,\"capabilities\":{\"drop\":[\"ALL\"]}},\"command\":[\"sh\",\"-c\",\"${cmd}\"]}]}}" >/dev/null 2>&1; then
    echo "PASS"
  else
    echo "FAIL (expected east-west baseline traffic failed!)"
    FAIL=1
  fi
}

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
echo "ALL ISOLATION TESTS PASSED (Invariant 4 verified)"
