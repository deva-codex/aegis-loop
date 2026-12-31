#!/usr/bin/env bash
# Live check of Tetragon policies inside range-dev/worker.
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
NS="${AEGIS_TEST_NS:-range-dev}"

cleanup() {
  kubectl delete tracingpolicynamespaced aegis-s1-custom-secret-guard aegis-tmp-exec-enforce -n "${NS}" --ignore-not-found >/dev/null 2>&1 || true
}
trap cleanup EXIT

echo "Checking baseline S1 observe policy..."
kubectl apply -f "${REPO_ROOT}/ebpf-policies/tetragon/02-credential-reads-observe.yaml"
sleep 3
BASE_OUT="$(kubectl exec -n "${NS}" deploy/worker -- python3 -c 'print(open("/srv/fixture/custom_api_key.txt").read().strip())')"
echo "${BASE_OUT}" | grep -q "SYNTHETIC_DEMO_KEY" || { echo "FAIL: baseline did not expose fixture"; exit 1; }
echo "PASS: baseline missed custom_api_key.txt as expected"

echo "Checking S1 Postfix enforce policy..."
kubectl apply -f "${REPO_ROOT}/ebpf-policies/tetragon/04-s1-gap-fix-reference.yaml"
sleep 4
set +e
REPLAY_OUT="$(kubectl exec -n "${NS}" deploy/worker -- python3 -c 'print(open("/srv/fixture/custom_api_key.txt").read())' 2>&1)"
REPLAY_RC=$?
set -e
if [[ "${REPLAY_RC}" -eq 0 ]] || echo "${REPLAY_OUT}" | grep -q "SYNTHETIC_DEMO_KEY"; then
  echo "FAIL: secret read was NOT blocked (rc=${REPLAY_RC})!"
  exit 1
fi
echo "PASS: S1 secret read blocked in kernel (rc=${REPLAY_RC})"

BENIGN_OUT="$(kubectl exec -n "${NS}" deploy/worker -- python3 -c 'print(open("/srv/fixture/app.conf").read().strip())')"
echo "${BENIGN_OUT}" | grep -q "env=range-dev" || { echo "FAIL: benign app.conf broke!"; exit 1; }
echo "PASS: benign /srv/fixture/app.conf still readable"

echo "Checking /tmp exec enforce policy..."
kubectl apply -f "${REPO_ROOT}/ebpf-policies/tetragon/01-tmp-exec-enforce.yaml"
sleep 4
TMP_OUT="$(kubectl exec -n "${NS}" deploy/worker -- python3 -c '
import os, shutil, subprocess
dst = "/tmp/aegis_exec_probe"
shutil.copy2("/bin/echo", dst)
os.chmod(dst, 0o755)
r = subprocess.run([dst, "PWNED_FROM_TMP"], capture_output=True, text=True, timeout=5)
print(f"RC={r.returncode} OUT={r.stdout.strip()}")
')"
if echo "${TMP_OUT}" | grep -q "PWNED_FROM_TMP"; then
  echo "FAIL: /tmp execution succeeded (${TMP_OUT})!"
  exit 1
fi
echo "PASS: /tmp execution killed in kernel (${TMP_OUT})"

echo "Checking worker health..."
HEALTH="$(kubectl exec -n "${NS}" deploy/gateway -- python3 -c 'import urllib.request; print(urllib.request.urlopen("http://worker.range-dev.svc.cluster.local:8080/healthz", timeout=3).read().decode())')"
echo "${HEALTH}" | grep -q '"status": "ok"' || { echo "FAIL: worker unhealthy (${HEALTH})"; exit 1; }
echo "ALL SEMANTIC TETRAGON POLICY TESTS PASSED"
