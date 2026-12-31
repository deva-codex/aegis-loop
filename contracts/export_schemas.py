"""Export deterministic JSON Schemas & SHA-256 manifest checksums (anti-ASI04)."""

from __future__ import annotations

import hashlib
import json
from pathlib import Path
from typing import Any

from pydantic import BaseModel

from contracts import mcp_tools
from contracts.audit import AuditEntry, LedgerCheckpoint, OpaDecisionInput
from contracts.incident import IncidentGraph, SanitizedTriageDTO
from contracts.ocsf import (
    APIActivityEvent,
    AuthenticationEvent,
    DetectionFindingEvent,
    FileActivityEvent,
    NetworkActivityEvent,
    ProcessActivityEvent,
)

OUTPUT_DIR = Path(__file__).resolve().parent / "generated"

SCHEMA_MODELS: dict[str, type[BaseModel]] = {
    "ocsf_file_activity": FileActivityEvent,
    "ocsf_process_activity": ProcessActivityEvent,
    "ocsf_detection_finding": DetectionFindingEvent,
    "ocsf_authentication": AuthenticationEvent,
    "ocsf_network_activity": NetworkActivityEvent,
    "ocsf_api_activity": APIActivityEvent,
    "sanitized_triage_dto": SanitizedTriageDTO,
    "incident_graph": IncidentGraph,
    "audit_entry": AuditEntry,
    "ledger_checkpoint": LedgerCheckpoint,
    "opa_decision_input": OpaDecisionInput,
}


def _collect_models() -> dict[str, type[BaseModel]]:
    models = dict(SCHEMA_MODELS)
    for tool_name, spec in sorted(mcp_tools.MCP_TOOL_REGISTRY.items()):
        models[f"mcp_{tool_name}_input"] = getattr(mcp_tools, spec.input_schema_class)
        models[f"mcp_{tool_name}_output"] = getattr(mcp_tools, spec.output_schema_class)
    return models


def export_all(output_dir: Path = OUTPUT_DIR) -> dict[str, str]:
    output_dir.mkdir(parents=True, exist_ok=True)
    checksums: dict[str, str] = {}
    for name, model in sorted(_collect_models().items()):
        schema: dict[str, Any] = model.model_json_schema()
        serialized = json.dumps(schema, sort_keys=True, indent=2) + "\n"
        target = output_dir / f"{name}.schema.json"
        target.write_text(serialized, encoding="utf-8")
        checksums[target.name] = hashlib.sha256(serialized.encode("utf-8")).hexdigest()

    permissions_dump = {
        name: spec.model_dump(mode="json")
        for name, spec in sorted(mcp_tools.MCP_TOOL_REGISTRY.items())
    }
    perm_bytes = (json.dumps(permissions_dump, sort_keys=True, indent=2) + "\n").encode("utf-8")
    perm_file = output_dir / "mcp_permissions.json"
    perm_file.write_text(perm_bytes.decode("utf-8"), encoding="utf-8")
    checksums[perm_file.name] = hashlib.sha256(perm_bytes).hexdigest()

    manifest = json.dumps({"schema_checksums": checksums}, sort_keys=True, indent=2) + "\n"
    (output_dir / "manifest.sha256.json").write_text(manifest, encoding="utf-8")
    return checksums


if __name__ == "__main__":
    exported = export_all()
    print(f"Exported {len(exported)} schemas + permission registry to {OUTPUT_DIR}")
