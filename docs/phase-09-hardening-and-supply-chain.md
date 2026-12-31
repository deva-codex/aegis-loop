# AEGIS-LOOP — Phase 9: Hardening & Supply Chain

## Deliverables
- Multi-stage non-root Dockerfiles (UID `10001`): `infra/docker/Dockerfile.blue-mesh`, `infra/docker/Dockerfile.purple-judge`
- Default-deny control-plane NetworkPolicies: `infra/k8s/control-plane-netpol.yaml`
- Workload identity & mTLS (`spiffe/spire v1.17.0`): `infra/k8s/spire-workload-identity.yaml`
- Isolated ServiceAccounts & secret-scope template: `infra/k8s/secrets-management.yaml`
- Tier 3 kill switch (< 10 s, preserves Tetragon/Falco/Wazuh/Ledger): `infra/scripts/emergency-stop.sh`
- CI policy drift checker (closes Phase 3 open issue): `infra/scripts/check_policy_drift.py`
- Security & agentic red-team CI workflow: `.github/workflows/ci-security.yml` (Ruff, Mypy, pytest + 50-case injection gate, OPA tests, policy drift, Semgrep, Trivy `v0.36.0`, CycloneDX SBOM via `anchore/sbom-action@v0.24.4`, `sigstore/cosign-installer@v4`)
