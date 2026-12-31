"""Append-only hash-chained audit ledger writer, verifier & Ed25519 checkpoint signer.

Verification Algorithm (published in docs/ledger-verification-spec.md):
  1. Start at sequence_no = 0 with expected_prev = "0" * 64 (GENESIS_HASH).
  2. For each ordered entry e_i:
     - Verify e_i.sequence_no == i.
     - Verify e_i.prev_hash == expected_prev.
     - Recompute H = SHA256(canonical_json(e_i without entry_hash))
       where canonical_json uses UTF-8, sort_keys=True, separators=(',', ':'), ensure_ascii=True.
     - Verify e_i.entry_hash == H.
     - Set expected_prev = H.
  3. If a LedgerCheckpoint is supplied:
     - Verify checkpoint.tip_hash == entry[checkpoint.up_to_seq].entry_hash.
     - Verify Ed25519 signature over "{up_to_seq}:{tip_hash}:{created_at.isoformat()}".
"""

from __future__ import annotations

import base64
import hashlib
import json
import sqlite3
import threading
from datetime import UTC, datetime
from pathlib import Path
from typing import Any
from uuid import UUID, uuid4

from contracts.audit import (
    GENESIS_HASH,
    AuditEntry,
    AuditEventType,
    LedgerCheckpoint,
    PolicyVerdict,
    create_audit_entry,
    verify_hash_chain,
)

LEDGER_SCHEMA_SQL = """
-- Separate PostgreSQL 17.12 DB & role isolated from Blue/Red agents (Invariant 6).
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
"""

POSTGRES_INSERT_SQL = """
INSERT INTO audit_ledger (
    sequence_no, trace_id, ts, actor_component, event_type, input_sha256,
    evidence_ids, model_id, model_version, prompt_version, tool_name,
    policy_verdict, human_approval_token, stated_rationale, prev_hash, entry_hash
) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
"""


def _checkpoint_message(up_to_seq: int, tip_hash: str, created_at: datetime) -> bytes:
    return f"{up_to_seq}:{tip_hash}:{created_at.isoformat()}".encode()


def build_checkpoint(
    *,
    up_to_seq: int,
    tip_hash: str,
    signer_key_id: str,
    private_key_pem: bytes | None = None,
) -> LedgerCheckpoint:
    """Sign a ledger tip checkpoint with Ed25519 (TEST- tag only when key omitted in unit tests)."""
    created = datetime.now(UTC)
    message = _checkpoint_message(up_to_seq, tip_hash, created)
    if private_key_pem is not None:
        from cryptography.hazmat.primitives.serialization import load_pem_private_key

        priv = load_pem_private_key(private_key_pem, password=None)
        sig_bytes = priv.sign(message)  # type: ignore[union-attr]
        sig_b64 = base64.b64encode(sig_bytes).decode("ascii")
    else:
        sig_b64 = "TEST-" + base64.b64encode(hashlib.sha256(message).digest()).decode("ascii")

    return LedgerCheckpoint(
        checkpoint_id=uuid4(),
        up_to_seq=up_to_seq,
        tip_hash=tip_hash,
        created_at=created,
        signer_key_id=signer_key_id,
        ed25519_signature_b64=sig_b64,
    )


def verify_checkpoint(
    checkpoint: LedgerCheckpoint,
    entries: list[AuditEntry],
    *,
    public_key_pem: bytes | None = None,
    require_ed25519: bool = True,
) -> tuple[bool, str]:
    """Verify checkpoint tip hash matches ledger and validate Ed25519 signature."""
    if checkpoint.up_to_seq >= len(entries):
        return False, f"checkpoint seq {checkpoint.up_to_seq} exceeds ledger len {len(entries)}"
    actual_tip = entries[checkpoint.up_to_seq].entry_hash
    if actual_tip != checkpoint.tip_hash:
        return False, "checkpoint tip_hash mismatch against ledger entry"

    message = _checkpoint_message(
        checkpoint.up_to_seq, checkpoint.tip_hash, checkpoint.created_at
    )
    if checkpoint.ed25519_signature_b64.startswith("TEST-"):
        if require_ed25519:
            return False, "unsigned TEST checkpoint rejected in strict mode"
        expected = "TEST-" + base64.b64encode(hashlib.sha256(message).digest()).decode("ascii")
        ok = checkpoint.ed25519_signature_b64 == expected
        return (ok, "test checkpoint valid" if ok else "test checkpoint digest mismatch")

    if public_key_pem is None:
        return False, "public_key_pem required to verify Ed25519 checkpoint"
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives.serialization import load_pem_public_key

        pub = load_pem_public_key(public_key_pem)
        pub.verify(base64.b64decode(checkpoint.ed25519_signature_b64), message)  # type: ignore[union-attr]
        return True, "Ed25519 checkpoint signature valid"
    except InvalidSignature:
        return False, "Ed25519 checkpoint signature invalid"


class LedgerChainStore:
    """Isolated append-only hash-chained ledger writer & verifier (SQLite WAL)."""

    def __init__(self, db_path: Path | str = ":memory:", *, metrics: Any | None = None) -> None:
        self._db_path = str(db_path)
        self._metrics = metrics
        self._lock = threading.Lock()
        self._conn = sqlite3.connect(self._db_path, check_same_thread=False, isolation_level=None)
        if self._db_path != ":memory:":
            self._conn.execute("PRAGMA journal_mode=WAL;")
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS audit_ledger (
                sequence_no INTEGER PRIMARY KEY,
                payload_json TEXT NOT NULL,
                prev_hash TEXT NOT NULL,
                entry_hash TEXT NOT NULL UNIQUE
            )
            """
        )
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS ledger_checkpoints (
                checkpoint_id TEXT PRIMARY KEY,
                up_to_seq INTEGER NOT NULL,
                payload_json TEXT NOT NULL
            )
            """
        )

    def append_entry(
        self,
        *,
        trace_id: UUID,
        actor_component: str,
        event_type: AuditEventType,
        raw_input: str,
        stated_rationale: str,
        evidence_ids: list[UUID] | None = None,
        model_id: str | None = None,
        model_version: str | None = None,
        prompt_version: str | None = None,
        tool_name: str | None = None,
        policy_verdict: PolicyVerdict | None = None,
        human_approval_token_id: UUID | None = None,
    ) -> AuditEntry:
        """Atomically compute prev_hash + SHA-256 entry_hash and append next sequence row."""
        input_hash = hashlib.sha256(raw_input.encode("utf-8")).hexdigest()
        with self._lock:
            self._conn.execute("BEGIN IMMEDIATE")
            try:
                row = self._conn.execute(
                    "SELECT sequence_no, entry_hash FROM audit_ledger "
                    "ORDER BY sequence_no DESC LIMIT 1"
                ).fetchone()
                next_seq = 0 if row is None else int(row[0]) + 1
                prev_hash = GENESIS_HASH if row is None else str(row[1])
                entry = create_audit_entry(
                    sequence_no=next_seq,
                    trace_id=trace_id,
                    timestamp=datetime.now(UTC),
                    actor_component=actor_component,
                    event_type=event_type,
                    input_sha256=input_hash,
                    stated_rationale=stated_rationale[:280],
                    prev_hash=prev_hash,
                    evidence_ids=evidence_ids,
                    model_id=model_id,
                    model_version=model_version,
                    prompt_version=prompt_version,
                    tool_name=tool_name,
                    policy_verdict=policy_verdict,
                    human_approval_token_id=human_approval_token_id,
                )
                self._conn.execute(
                    "INSERT INTO audit_ledger (sequence_no, payload_json, prev_hash, entry_hash) "
                    "VALUES (?, ?, ?, ?)",
                    (
                        entry.sequence_no,
                        entry.model_dump_json(),
                        entry.prev_hash,
                        entry.entry_hash,
                    ),
                )
                self._conn.execute("COMMIT")
                if self._metrics is not None:
                    self._metrics.set_gauge("aegis_ledger_entries_total", float(next_seq + 1))
                return entry
            except Exception:
                self._conn.execute("ROLLBACK")
                raise

    def read_all(self) -> list[AuditEntry]:
        with self._lock:
            rows = self._conn.execute(
                "SELECT payload_json FROM audit_ledger ORDER BY sequence_no ASC"
            ).fetchall()
        return [AuditEntry.model_validate_json(r[0]) for r in rows]

    def write_checkpoint(
        self, *, signer_key_id: str, private_key_pem: bytes | None = None
    ) -> LedgerCheckpoint:
        entries = self.read_all()
        if not entries:
            raise ValueError("Cannot checkpoint an empty ledger")
        tip = entries[-1]
        cp = build_checkpoint(
            up_to_seq=tip.sequence_no,
            tip_hash=tip.entry_hash,
            signer_key_id=signer_key_id,
            private_key_pem=private_key_pem,
        )
        with self._lock:
            self._conn.execute(
                "INSERT INTO ledger_checkpoints (checkpoint_id, up_to_seq, payload_json) "
                "VALUES (?, ?, ?)",
                (str(cp.checkpoint_id), cp.up_to_seq, cp.model_dump_json()),
            )
        return cp

    def run_verification_job(
        self,
        *,
        checkpoint: LedgerCheckpoint | None = None,
        public_key_pem: bytes | None = None,
        require_ed25519: bool = True,
    ) -> tuple[bool, str]:
        """Periodic integrity verifier updating Prometheus ledger health gauge."""
        entries = self.read_all()
        ok, msg = verify_hash_chain(entries)
        if ok and checkpoint is not None:
            ok, msg = verify_checkpoint(
                checkpoint,
                entries,
                public_key_pem=public_key_pem,
                require_ed25519=require_ed25519,
            )
        if self._metrics is not None:
            self._metrics.set_gauge("aegis_ledger_integrity_ok", 1.0 if ok else 0.0)
            self._metrics.set_gauge("aegis_ledger_entries_total", float(len(entries)))
        return ok, msg

    def close(self) -> None:
        with self._lock:
            self._conn.close()


def _cli_main() -> int:
    import argparse

    parser = argparse.ArgumentParser(description="Verify AEGIS-LOOP hash-chained audit ledger")
    parser.add_argument("db_path", type=Path)
    args = parser.parse_args()
    store = LedgerChainStore(args.db_path)
    try:
        ok, msg = store.run_verification_job()
        print(json.dumps({"ok": ok, "message": msg}))
        return 0 if ok else 1
    finally:
        store.close()


if __name__ == "__main__":
    raise SystemExit(_cli_main())
