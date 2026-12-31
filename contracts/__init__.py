"""Typed, fail-closed data contracts shared across AEGIS-LOOP planes."""

from contracts.audit import (
    GENESIS_HASH,
    AuditEntry,
    LedgerCheckpoint,
    PolicyVerdict,
    compute_entry_hash,
    create_audit_entry,
    verify_hash_chain,
)
from contracts.incident import (
    AtlasTechniqueId,
    AttackTechniqueId,
    AutonomyLevel,
    BudgetState,
    IncidentGraph,
    IncidentPhase,
    SafeIdentifier,
    SanitizedTriageDTO,
    Sha256Hex,
    ThreatCategory,
)
from contracts.mcp_tools import (
    MCP_TOOL_REGISTRY,
    PROTECTED_NAMESPACES,
    ToolPermissionSpec,
)
from contracts.ocsf import (
    APIActivityEvent,
    AuthenticationEvent,
    DetectionFindingEvent,
    FileActivityEvent,
    NetworkActivityEvent,
    OCSFEvent,
    ProcessActivityEvent,
)

__all__ = [
    "GENESIS_HASH",
    "MCP_TOOL_REGISTRY",
    "PROTECTED_NAMESPACES",
    "APIActivityEvent",
    "AtlasTechniqueId",
    "AttackTechniqueId",
    "AuditEntry",
    "AuthenticationEvent",
    "AutonomyLevel",
    "BudgetState",
    "DetectionFindingEvent",
    "FileActivityEvent",
    "IncidentGraph",
    "IncidentPhase",
    "LedgerCheckpoint",
    "NetworkActivityEvent",
    "OCSFEvent",
    "PolicyVerdict",
    "ProcessActivityEvent",
    "SafeIdentifier",
    "SanitizedTriageDTO",
    "Sha256Hex",
    "ThreatCategory",
    "ToolPermissionSpec",
    "compute_entry_hash",
    "create_audit_entry",
    "verify_hash_chain",
]
