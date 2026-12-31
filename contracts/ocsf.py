"""OCSF v1.10.0 typed models for AEGIS-LOOP normalized telemetry.

WARNING (Invariant 2): These models carry raw, untrusted telemetry (cmdlines,
file paths, usernames, HTTP fields). They MUST only be parsed by the Vector
pipeline and the tool-less Triage node — NEVER passed directly into prompts of
agents that hold mutating tools.

Verified class_uid / category_uid / activity_id values from schema.ocsf.io:
- File System Activity:  class_uid=1001, category_uid=1 (1=Create,2=Read,3=Update,4=Delete)
- Process Activity:      class_uid=1007, category_uid=1 (1=Launch,2=Terminate,3=Open,4=Inject)
- Detection Finding:     class_uid=2004, category_uid=2 (1=Create)
- Authentication:        class_uid=3002, category_uid=3 (1=Logon,2=Logoff)
- Network Activity:      class_uid=4001, category_uid=4 (1=Open,2=Close)
- API Activity:          class_uid=6003, category_uid=6 (1=Create,2=Read,3=Update,4=Delete)
"""

from __future__ import annotations

from datetime import datetime
from enum import IntEnum
from typing import Annotated, Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field, model_validator

OCSF_SCHEMA_VERSION = "1.10.0"

ScalarValue = str | int | float | bool | None


class SeverityId(IntEnum):
    UNKNOWN = 0
    INFORMATIONAL = 1
    LOW = 2
    MEDIUM = 3
    HIGH = 4
    CRITICAL = 5
    FATAL = 6


class StatusId(IntEnum):
    UNKNOWN = 0
    SUCCESS = 1
    FAILURE = 2
    OTHER = 99


class OCSFStrictModel(BaseModel):
    """Fail-closed base model rejecting unexpected fields."""

    model_config = ConfigDict(extra="forbid", frozen=True)


class Product(OCSFStrictModel):
    name: str = Field(min_length=1, max_length=128)
    vendor_name: str = Field(min_length=1, max_length=128)
    version: str | None = Field(default=None, max_length=64)


class Metadata(OCSFStrictModel):
    version: str = Field(default=OCSF_SCHEMA_VERSION)
    product: Product
    event_code: str | None = Field(default=None, max_length=128)
    log_name: str | None = Field(default=None, max_length=128)
    uid: UUID


class ContainerContext(OCSFStrictModel):
    name: str | None = Field(default=None, max_length=128)
    uid: str | None = Field(default=None, max_length=128)
    pod_name: str | None = Field(default=None, max_length=128)
    pod_uid: UUID | None = None
    namespace: str | None = Field(default=None, max_length=63)
    image_name: str | None = Field(default=None, max_length=256)
    image_digest: str | None = Field(default=None, max_length=128)


class FileInfo(OCSFStrictModel):
    name: str = Field(min_length=1, max_length=255)
    path: str = Field(min_length=1, max_length=1024)
    type_id: int = Field(default=1, ge=0, le=99)
    uid: str | None = Field(default=None, max_length=128)
    sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")


class ProcessInfo(OCSFStrictModel):
    pid: int = Field(ge=0)
    name: str = Field(min_length=1, max_length=255)
    cmd_line: str | None = Field(default=None, max_length=4096)
    uid: str | None = Field(default=None, max_length=128)
    file: FileInfo | None = None
    parent_pid: int | None = Field(default=None, ge=0)
    container: ContainerContext | None = None


class UserInfo(OCSFStrictModel):
    name: str = Field(min_length=1, max_length=256)
    uid: str | None = Field(default=None, max_length=128)
    groups: list[str] = Field(default_factory=list, max_length=32)


class Actor(OCSFStrictModel):
    user: UserInfo | None = None
    process: ProcessInfo | None = None


class NetworkEndpoint(OCSFStrictModel):
    ip: str | None = Field(default=None, max_length=45)
    port: int | None = Field(default=None, ge=0, le=65535)
    hostname: str | None = Field(default=None, max_length=255)
    namespace: str | None = Field(default=None, max_length=63)


class AttackMapping(OCSFStrictModel):
    tactic_uid: str | None = Field(default=None, pattern=r"^TA\d{4}$")
    technique_uid: str | None = Field(default=None, pattern=r"^T\d{4}(\.\d{3})?$")


class FindingInfo(OCSFStrictModel):
    uid: str = Field(min_length=1, max_length=128)
    title: str = Field(min_length=1, max_length=256)
    rule_id: str | None = Field(default=None, max_length=128)
    attacks: list[AttackMapping] = Field(default_factory=list, max_length=16)


class APIInfo(OCSFStrictModel):
    operation: str = Field(min_length=1, max_length=128)
    resource_type: str | None = Field(default=None, max_length=128)
    resource_name: str | None = Field(default=None, max_length=256)
    namespace: str | None = Field(default=None, max_length=63)


class AIOperationProfile(OCSFStrictModel):
    """OCSF v1.10.0 ai_operation profile metadata (non-sensitive summary only)."""

    model_id: str = Field(min_length=1, max_length=128)
    provider: str = Field(min_length=1, max_length=64)
    input_tokens: int = Field(ge=0)
    output_tokens: int = Field(ge=0)
    operation_status: Literal["ok", "rate_limited", "budget_blocked", "error"]


class OCSFBaseEvent(OCSFStrictModel):
    """Base fields shared by all supported OCSF v1.10.0 event classes."""

    evidence_id: UUID
    trace_id: UUID | None = None
    time: datetime
    metadata: Metadata
    category_uid: int
    class_uid: int
    activity_id: int
    type_uid: int
    severity_id: SeverityId
    status_id: StatusId = StatusId.UNKNOWN
    message: str = Field(default="", max_length=2048)
    raw_data_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    unmapped: dict[str, ScalarValue] = Field(default_factory=dict, max_length=32)

    @model_validator(mode="after")
    def verify_type_uid(self) -> OCSFBaseEvent:
        expected = self.class_uid * 100 + self.activity_id
        if self.type_uid != expected:
            raise ValueError(
                f"OCSF type_uid mismatch: got {self.type_uid}, expected {expected} "
                f"(class_uid={self.class_uid} * 100 + activity_id={self.activity_id})"
            )
        return self


class FileActivityEvent(OCSFBaseEvent):
    category_uid: Literal[1] = 1
    class_uid: Literal[1001] = 1001
    activity_id: Literal[1, 2, 3, 4]
    actor: Actor
    file: FileInfo


class ProcessActivityEvent(OCSFBaseEvent):
    category_uid: Literal[1] = 1
    class_uid: Literal[1007] = 1007
    activity_id: Literal[1, 2, 3, 4]
    actor: Actor
    process: ProcessInfo


class DetectionFindingEvent(OCSFBaseEvent):
    category_uid: Literal[2] = 2
    class_uid: Literal[2004] = 2004
    activity_id: Literal[1] = 1
    finding_info: FindingInfo
    evidence_refs: list[UUID] = Field(default_factory=list, max_length=64)
    enforced_action: Literal[
        "none", "post", "override_eperm", "sigkill", "override_and_sigkill"
    ] = "none"
    container: ContainerContext | None = None
    ai_operation: AIOperationProfile | None = None


class AuthenticationEvent(OCSFBaseEvent):
    category_uid: Literal[3] = 3
    class_uid: Literal[3002] = 3002
    activity_id: Literal[1, 2]
    user: UserInfo
    src_endpoint: NetworkEndpoint | None = None
    dst_endpoint: NetworkEndpoint | None = None
    auth_protocol: str | None = Field(default=None, max_length=64)


class NetworkActivityEvent(OCSFBaseEvent):
    category_uid: Literal[4] = 4
    class_uid: Literal[4001] = 4001
    activity_id: Literal[1, 2]
    src_endpoint: NetworkEndpoint
    dst_endpoint: NetworkEndpoint
    protocol_name: Literal["tcp", "udp", "icmp", "http", "https", "dns"] = "tcp"
    actor: Actor | None = None


class APIActivityEvent(OCSFBaseEvent):
    category_uid: Literal[6] = 6
    class_uid: Literal[6003] = 6003
    activity_id: Literal[1, 2, 3, 4]
    actor: Actor
    api: APIInfo
    src_endpoint: NetworkEndpoint | None = None
    http_status_code: int | None = Field(default=None, ge=100, le=599)


OCSFEvent = Annotated[
    FileActivityEvent
    | ProcessActivityEvent
    | DetectionFindingEvent
    | AuthenticationEvent
    | NetworkActivityEvent
    | APIActivityEvent,
    Field(discriminator="class_uid"),
]
