# AEGIS-LOOP — Phase 4: Cyber Range & Telemetry Pipeline

> **Status:** Complete (files written in `d:\A N T I`; VM/cluster checks pending Ubuntu VM boot)  
> **Date:** 2026-12-31

## Deliverables

- **Terraform VM + `k3s v1.36.8+k3s1` bootstrap:**
  - `infra/terraform/main.tf`, `variables.tf`, `cloud-init.yaml.tftpl` (`dmacvicar/libvirt ~> 0.9.9`, 26 GiB RAM, 8 vCPU, 160 GiB disk, swap off, `vm.max_map_count=262144`, Traefik disabled, Flannel + NetworkPolicy enabled, K8s audit logging configured).
  - `infra/scripts/verify-kernel-ebpf.sh` (verifies kernel >= 5.10, BTF `/sys/kernel/btf/vmlinux`, `CONFIG_BPF_KPROBE_OVERRIDE`, `CONFIG_BPF_LSM`, and active `bpf` LSM).
- **Cluster & Telemetry stack:**
  - `infra/k3s/namespaces.yaml`, `infra/k3s/audit-policy.yaml`
  - `infra/helm/tetragon-values.yaml` (`v1.8.0`), `infra/helm/falco-values.yaml` (`v0.45.2`, `modern_ebpf`)
  - `infra/telemetry/redpanda.yaml` (`v26.3.2`, `--smp 1 --memory 1G --overprovisioned`, 4 topics)
  - `infra/telemetry/vector-ocsf.yaml` (`v0.57.0` VRL normalizer -> OCSF `v1.10.0` `1007`/`2004`/`6003` + embedded `vector test` unit tests)
  - `infra/telemetry/wazuh-5-notes.md`
- **Vulnerable microservice target, isolation & benign loadgen:**
  - `cyber-range/apps/target_api.py`, `Dockerfile` (non-root UID `10001`, synthetic S1/S2/S3 vectors)
  - `cyber-range/k8s/range-workloads.yaml`, `network-isolation.yaml` (default-deny ingress+egress)
  - `cyber-range/loadgen/benign_loadgen.py`, `deployment.yaml`
  - `cyber-range/tests/test_isolation.sh` (Invariant 4 failing egress proof)
- **Tests:** `tests/test_phase4_range.py`
