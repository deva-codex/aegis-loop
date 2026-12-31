# AEGIS-LOOP — Phase 5: Detection & Kernel Enforcement

## Deliverables
- **Tetragon `v1.8.0` `TracingPolicyNamespaced` manifests** (`ebpf-policies/tetragon/`):
  - `01-tmp-exec-observe.yaml` & `01-tmp-exec-enforce.yaml` (`lsmhooks: bprm_check_security`, TOCTOU-resistant `/tmp/` + `/dev/shm/` block via `Override` `-1` + `Sigkill`).
  - `02-credential-reads-observe.yaml` & `02-credential-reads-enforce.yaml` (`/etc/shadow` only — **intentional S1 gap** omits `/srv/fixture/custom_api_key.txt`).
  - `03-container-escape-observe.yaml` (`sys_mount` / `sys_unshare` observe).
  - `04-s1-gap-fix-reference.yaml` (reference closed-loop fix protecting `/srv/fixture/custom_api_key.txt`).
- **Falco `v0.45.2` custom rules** (`ebpf-policies/falco/aegis_rules.yaml`).
- **Canonical Sigma + dual-path translator** (`ebpf-policies/sigma/`):
  - 4 rules: `tmp-exec.yml`, `credential-file-read.yml`, `container-escape-probe.yml`, `k8s-sa-token-secret-access.yml`.
  - `translate_sigma.py` outputs (1) Wazuh `5.0.0` WCS-mapped Sigma YAML and (2) `pySigma v2.5.0` / `pySigma-backend-opensearch v1.1.0` DSL JSON (with deterministic offline fallback).
- **Wazuh `5.0.0` YAML decoder** (`ebpf-policies/wazuh/decoders/aegis-ocsf-decoder.yaml`).
- **Safe rollout FSM & AST blast-radius linter** (`ebpf-policies/rollout.py`).
- **Tests:** `tests/test_phase5_detection.py`.

## Contract Fix Logged
- Updated `contracts/mcp_tools.py` line 222 from `lsmHooks` to `lsmhooks` to match Tetragon's official CRD field casing.
