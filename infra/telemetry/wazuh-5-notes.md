# Wazuh 5.0.0 Deployment Notes (Embedded OpenSearch 3, Native Sigma Engine)

- **Images (pinned):**
  - `wazuh/wazuh-indexer:5.0.0` (JVM heap: `-Xms2g -Xmx2g`, 4.0 GiB container limit)
  - `wazuh/wazuh-manager:5.0.0` (1.0 GiB limit; Filebeat removed in 5.0.0)
  - `wazuh/wazuh-dashboard:5.0.0` *(optional `--profile ui`, +0.8 GiB RAM)*
- **Kernel prerequisite:** `vm.max_map_count=262144` and swap disabled (configured in `cloud-init.yaml.tftpl`).
- **PKI setup (per official 5.0.0 docs):**
  ```bash
  curl -fsSo wazuh-certs-tool.sh https://packages.wazuh.com/production/5.x/installation-assistant/wazuh-certs-tool-5.0.0.sh
  curl -fsSo config.yml https://packages.wazuh.com/production/5.x/installation-assistant/config-5.0.0.yml
  # Verify checksums before running!
  ```
- **Ingestion bridge (`Redpanda -> Wazuh Indexer`):**
  Vector consumes or fans out normalized OCSF JSON to an `ocsf-aegis-*` index on `wazuh-indexer:9200` (mTLS HTTPS) **in parallel** with Wazuh 5.0.0 WCS mappings — tested in Phase 5.
- **`[UNVERIFIED]` items to probe immediately once `wazuh-indexer:5.0.0` is running:**
  1. Exact REST API paths for Content Manager draft/test/promote Sigma rules.
  2. Minimum OpenSearch 3 Security Analytics detector schedule interval (confirm whether < 5s or 1 min; split `MTTD_stream` vs `MTTD_indexer` accordingly).
  3. Fallback if a 5.0.0 early-release blocker appears: pin `wazuh/wazuh-*:4.14.x` and run legacy XML converter in Phase 5.
