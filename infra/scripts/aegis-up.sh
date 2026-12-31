#!/usr/bin/env bash
# Installs the slim AEGIS-LOOP stack on an Ubuntu 24.04/26.04 VM.
#   bash infra/scripts/aegis-up.sh                 # pulls GHCR v0.1.0 images
#   bash infra/scripts/aegis-up.sh --local-build   # builds images locally
#   bash infra/scripts/aegis-up.sh --skip-k3s      # reuse an existing cluster
set -euo pipefail

REPO_ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOCAL_BUILD=0
SKIP_K3S=0
DASH_PORT=8090
K3S_VERSION="v1.36.8+k3s1"
TETRAGON_CHART="1.8.0"
FALCO_CHART="9.2.2"
OPA_VERSION="v1.23.3"
VECTOR_VERSION="v0.57.0"

while [[ $# -gt 0 ]]; do
  case "$1" in
    --local-build) LOCAL_BUILD=1; shift ;;
    --skip-k3s) SKIP_K3S=1; shift ;;
    --port) DASH_PORT="$2"; shift 2 ;;
    -h|--help)
      sed -n '2,6p' "$0"
      exit 0
      ;;
    *) echo "Unknown flag: $1" >&2; exit 2 ;;
  esac
done

export PATH="$HOME/.local/bin:$PATH"
mkdir -p "$HOME/.local/bin"

echo "Checking kernel eBPF/BTF support..."
bash "${REPO_ROOT}/infra/scripts/verify-kernel-ebpf.sh"
AVAIL_MB="$(free -m | awk '/Mem:/ {print $7}')"
if [[ "${AVAIL_MB}" -lt 3072 ]]; then
  echo "WARN: Only ${AVAIL_MB} MiB RAM available. Slim profile recommends >= 4096 MiB free."
fi

echo "Installing helm, opa (${OPA_VERSION}), and vector (${VECTOR_VERSION})..."
if ! command -v helm >/dev/null 2>&1; then
  TMPD="$(mktemp -d)"
  HELM_TAG="$(curl -fsSL https://api.github.com/repos/helm/helm/releases/latest | python3 -c 'import sys,json; print(json.load(sys.stdin)["tag_name"])')"
  curl -fsSL "https://get.helm.sh/helm-${HELM_TAG}-linux-amd64.tar.gz" -o "${TMPD}/helm.tgz"
  tar -xzf "${TMPD}/helm.tgz" -C "${TMPD}"
  mv "${TMPD}/linux-amd64/helm" "$HOME/.local/bin/helm"
  chmod +x "$HOME/.local/bin/helm"
  rm -rf "${TMPD}"
fi
if ! command -v opa >/dev/null 2>&1; then
  curl -fsSL "https://openpolicyagent.org/downloads/${OPA_VERSION}/opa_linux_amd64_static" -o "$HOME/.local/bin/opa"
  chmod +x "$HOME/.local/bin/opa"
fi
if ! command -v vector >/dev/null 2>&1; then
  TMPD="$(mktemp -d)"
  VER_NO_V="${VECTOR_VERSION#v}"
  curl -fsSL "https://github.com/vectordotdev/vector/releases/download/${VECTOR_VERSION}/vector-${VER_NO_V}-x86_64-unknown-linux-gnu.tar.gz" -o "${TMPD}/vector.tgz"
  tar -xzf "${TMPD}/vector.tgz" -C "${TMPD}"
  mv "$(find "${TMPD}" -type f -name vector | head -n 1)" "$HOME/.local/bin/vector"
  chmod +x "$HOME/.local/bin/vector"
  rm -rf "${TMPD}"
fi

echo "Configuring k3s ${K3S_VERSION}..."
if [[ "${SKIP_K3S}" -eq 0 ]]; then
  sudo mkdir -p -m 700 /var/lib/rancher/k3s/server/logs
  sudo mkdir -p -m 755 /etc/rancher/k3s
  sudo cp "${REPO_ROOT}/infra/k3s/audit-policy.yaml" /var/lib/rancher/k3s/server/audit.yaml
  sudo chmod 600 /var/lib/rancher/k3s/server/audit.yaml
  sudo tee /etc/rancher/k3s/config.yaml >/dev/null <<'EOF'
write-kubeconfig-mode: "0600"
disable:
  - traefik
kube-apiserver-arg:
  - "audit-policy-file=/var/lib/rancher/k3s/server/audit.yaml"
  - "audit-log-path=/var/lib/rancher/k3s/server/logs/audit.log"
  - "audit-log-maxage=14"
  - "audit-log-maxbackup=5"
  - "audit-log-maxsize=100"
EOF
  sudo chmod 600 /etc/rancher/k3s/config.yaml
  if ! command -v k3s >/dev/null 2>&1; then
    curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="${K3S_VERSION}" sh -
  fi
  sudo systemctl enable --now k3s
  mkdir -p -m 700 "$HOME/.kube"
  sudo cp /etc/rancher/k3s/k3s.yaml "$HOME/.kube/config"
  sudo chown "$(id -u):$(id -g)" "$HOME/.kube/config"
  chmod 600 "$HOME/.kube/config"
fi
export KUBECONFIG="${KUBECONFIG:-$HOME/.kube/config}"
kubectl wait --for=condition=Ready nodes --all --timeout=120s

if [[ "${LOCAL_BUILD}" -eq 1 ]]; then
  echo "Building local images..."
  sudo docker build -t aegis-loop/target-api:0.1.0 "${REPO_ROOT}/cyber-range/apps"
  sudo docker build -t aegis-loop/benign-loadgen:0.1.0 "${REPO_ROOT}/cyber-range/loadgen"
  sudo docker build -f "${REPO_ROOT}/infra/docker/Dockerfile.dashboard" -t ghcr.io/deva-codex/aegis-loop/aegis-dashboard:v0.1.0 "${REPO_ROOT}"
  for img in aegis-loop/target-api:0.1.0 aegis-loop/benign-loadgen:0.1.0 ghcr.io/deva-codex/aegis-loop/aegis-dashboard:v0.1.0; do
    sudo docker save "${img}" | sudo k3s ctr -n k8s.io images import -
  done
fi

echo "Applying namespaces, network policies, range, and dashboard..."
kubectl apply -f "${REPO_ROOT}/infra/k3s/namespaces.yaml"
kubectl apply -f "${REPO_ROOT}/cyber-range/k8s/network-isolation.yaml"
kubectl apply -f "${REPO_ROOT}/cyber-range/k8s/range-workloads.yaml"
kubectl apply -f "${REPO_ROOT}/cyber-range/loadgen/deployment.yaml"
kubectl apply -f "${REPO_ROOT}/infra/k8s/aegis-slim-bundle.yaml"

echo "Installing Tetragon (${TETRAGON_CHART}) and Falco (${FALCO_CHART})..."
TMPD="$(mktemp -d)"
curl -fsSL "https://helm.cilium.io/tetragon-${TETRAGON_CHART}.tgz" -o "${TMPD}/tetragon.tgz"
curl -fsSL "https://github.com/falcosecurity/charts/releases/download/falco-${FALCO_CHART}/falco-${FALCO_CHART}.tgz" -o "${TMPD}/falco.tgz"
helm upgrade --install tetragon "${TMPD}/tetragon.tgz" -n kube-system -f "${REPO_ROOT}/infra/helm/tetragon-values.yaml" --wait --timeout 300s
helm upgrade --install falco "${TMPD}/falco.tgz" -n telemetry -f "${REPO_ROOT}/infra/helm/falco-values.yaml" --wait --timeout 300s
rm -rf "${TMPD}"

echo "Applying observe-mode baseline policies..."
kubectl apply -f "${REPO_ROOT}/ebpf-policies/tetragon/01-tmp-exec-observe.yaml"
kubectl apply -f "${REPO_ROOT}/ebpf-policies/tetragon/02-credential-reads-observe.yaml"
kubectl apply -f "${REPO_ROOT}/ebpf-policies/tetragon/03-container-escape-observe.yaml"

kubectl rollout status deployment/aegis-dashboard -n purple-judge --timeout=120s

cat <<EOF

Ready.
  Dashboard   : http://127.0.0.1:${DASH_PORT}
  Port-forward: kubectl port-forward -n purple-judge svc/aegis-dashboard ${DASH_PORT}:8090
  Isolation   : bash cyber-range/tests/test_isolation.sh
  Stop        : bash infra/scripts/emergency-stop.sh
  Note        : kube-router updates NetworkPolicy asynchronously on pod start; use Cilium or host nftables to close the t=0 window.
EOF
