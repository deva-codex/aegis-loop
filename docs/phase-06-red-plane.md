# AEGIS-LOOP — Phase 6: Red Plane (Adversary Emulation)

## `mitre/mcp` Check
Checked `https://github.com/mitre/mcp` (Apache-2.0, Caldera v5.x plugin). Rejected as an in-process runtime because it runs a ReAct loop inside Caldera, bypassing our external OPA gate and blurring Red/Blue trust boundaries (ADR-005). Built external allowlist-only wrapper `mcp-servers/caldera_mcp.py` instead.

## Deliverables
- `red-plane/caldera/deployment.yaml` & `exfil_sink.py` (headless Caldera `5.3.0` + in-range mock exfil sink on `:8443`)
- `red-plane/stix/retriever.py` & `sample_bundle.json` (SHA-256-pinned read-only SQLite FTS5 STIX 2.1 retriever)
- `red-plane/abilities/` (8 reviewed synthetic non-exploit Caldera ability YAMLs covering S1/S2/S3)
- `red-plane/scenarios/` (3 full ground-truth scenarios: S1, S2, S3)
- `red-plane/planner/bounded_planner.py` (selects only reviewed, enabled UUIDs; no free-form commands)
- `mcp-servers/caldera_mcp.py` (`FastMCP 4.2.11` OPA-gated REST v2 wrapper)
- `tests/test_phase6_red_plane.py`
