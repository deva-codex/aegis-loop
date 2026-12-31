"""Append-only PostgreSQL 17.12 ledger DDL & Ed25519 checkpoint signer (Invariant 6)."""

from __future__ import annotations

import base64
import hashlib
from datetime import UTC, datetime
from uuid import uuid4

from contracts.audit import LedgerCheckpoint

LEDGER_SCHEMA_SQL = """
-- Separate DB & role isolated from Blue/Red agents (Invariant 6).
CREATE TABLE IF NOT EXISTS audit_ledger (
    sequence_no          BIGINT PRIMARY KEY,
    trace_id             UUID NOT NULL,
    ts                   TIMESTAMPTZ NOT NULL,
    actor_component      TEXT NOT NULL,
    event_type           TEXT NOT NULL,
    input_sha256         CHAR(64) NOT NULL,
    evidence_ids         JSONB NOT NULL DEFAULT '[]'::jsonb,
    model_id             TEXT,
    model_version        TEXT,
    prompt_version       TEXT,
    tool_name            TEXT,
    policy_verdict       JSONB,
    human_approval_token UUID,
    stated_rationale     VARCHAR(280) NOT NULL,
    prev_hash            CHAR(64) NOT NULL,
    entry_hash           CHAR(64) NOT NULL UNIQUE
);

CREATE TABLE IF NOT EXISTS ledger_checkpoints (
    checkpoint_id         UUID PRIMARY KEY,
    up_to_seq             BIGINT NOT NULL,
    tip_hash              CHAR(64) NOT NULL,
    created_at            TIMESTAMPTZ NOT NULL,
    signer_key_id         TEXT NOT NULL,
    ed25519_signature_b64 TEXT NOT NULL
);

REVOKE UPDATE, DELETE, TRUNCATE ON audit_ledger FROM PUBLIC;
REVOKE UPDATE, DELETE, TRUNCATE ON ledger_checkpoints FROM PUBLIC;
-- Grant ONLY INSERT + SELECT to dedicated out-of-band `ledger_writer` role.
-- Agent DB roles (`langgraph_rw`, `mlflow_rw`) receive ZERO privileges on this database.
"""


def build_checkpoint(
    *,
    up_to_seq: int,
    tip_hash: str,
    signer_key_id: str,
    private_key_pem: bytes | None = None,
) -> LedgerCheckpoint:
    """Sign a ledger tip checkpoint with Ed25519 (requires `cryptography` in prod)."""
    created = datetime.now(UTC)
    message = f"{up_to_seq}:{tip_hash}:{created.isoformat()}".encode("utf-8")
    if private_key_pem is not None:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        priv = load_pem_private_key(private_key_pem, password=None)
        sig_bytes = priv.sign(message)  # type: ignore[union-attr]
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    else:
        # Offline deterministic test-only digest tag (never valid in production verification).
        sig_b64 = "TEST-" + base64.b64encode(hashlib.sha256(message).digest()).decode("ascii")

    return LedgerCheckpoint(
        checkpoint_id=uuid4(),
        up_to_seq=up_to_seq,
        tip_hash=tip_hash,
        created_at=created,
        signer_key_id=signer_key_id,
        ed25519_signature_b64=sig_b64,
    )
