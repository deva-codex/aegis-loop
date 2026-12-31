"""Read-only, SHA-256-pinned STIX 2.1 retrieval pipeline using SQLite FTS5 (anti-ASI06).

Agents can ONLY query this index read-only; runtime ingestion requires a human-pinned
SHA-256 bundle digest matching the Git-reviewed bundle file.
"""

from __future__ import annotations

import hashlib
import json
import sqlite3
from dataclasses import dataclass
from pathlib import Path


@dataclass(frozen=True)
class StixHit:
    stix_id: str
    technique_id: str
    name: str
    tactics: tuple[str, ...]
    title_sha256: str
    bundle_sha256: str


class StixRetriever:
    def __init__(self, db_path: Path | str = ":memory:") -> None:
        self._conn = sqlite3.connect(str(db_path))
        self._conn.execute(
            """
            CREATE TABLE IF NOT EXISTS stix_docs (
                stix_id TEXT PRIMARY KEY,
                technique_id TEXT,
                name TEXT,
                description TEXT,
                tactics TEXT,
                title_sha256 TEXT,
                bundle_sha256 TEXT
            )
            """
        )
        self._conn.execute(
            """
            CREATE VIRTUAL TABLE IF NOT EXISTS stix_fts
            USING fts5(
                stix_id, technique_id, name, description,
                content='stix_docs', content_rowid='rowid', tokenize='porter unicode61'
            )
            """
        )
        self._conn.commit()

    def ingest_pinned_bundle(self, bundle_path: Path, expected_sha256: str) -> int:
        raw_bytes = bundle_path.read_bytes()
        actual = hashlib.sha256(raw_bytes).hexdigest()
        if actual != expected_sha256:
            raise ValueError(
                f"STIX bundle integrity check failed: expected {expected_sha256}, got {actual}"
            )
        bundle = json.loads(raw_bytes.decode("utf-8"))
        if bundle.get("type") != "bundle" or not isinstance(bundle.get("objects"), list):
            raise ValueError("Invalid STIX 2.1 bundle envelope")

        count = 0
        for obj in bundle["objects"]:
            if obj.get("type") != "attack-pattern":
                continue
            ext_id = ""
            for ref in obj.get("external_references", []):
                if ref.get("source_name") == "mitre-attack" and ref.get("external_id"):
                    ext_id = str(ref["external_id"])
                    break
            tactics = [
                str(p.get("phase_name", ""))
                for p in obj.get("kill_chain_phases", [])
                if p.get("phase_name")
            ]
            name = str(obj.get("name", ""))
            desc = str(obj.get("description", ""))
            title_hash = hashlib.sha256(name.encode("utf-8")).hexdigest()
            self._conn.execute(
                """
                INSERT OR REPLACE INTO stix_docs
                (stix_id, technique_id, name, description, tactics, title_sha256, bundle_sha256)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (obj["id"], ext_id, name, desc, ",".join(tactics), title_hash, actual),
            )
            count += 1
        self._conn.execute("INSERT INTO stix_fts(stix_fts) VALUES('rebuild')")
        self._conn.commit()
        return count

    def search(
        self,
        *,
        technique_id: str | None = None,
        keyword: str | None = None,
        max_results: int = 5,
    ) -> list[StixHit]:
        limit = max(1, min(max_results, 10))
        if technique_id:
            rows = self._conn.execute(
                "SELECT stix_id, technique_id, name, tactics, title_sha256, bundle_sha256 "
                "FROM stix_docs WHERE technique_id = ? LIMIT ?",
                (technique_id, limit),
            ).fetchall()
        elif keyword:
            safe_kw = "".join(ch for ch in keyword if ch.isalnum() or ch in (" ", "-", "_", "."))
            if not safe_kw.strip():
                return []
            rows = self._conn.execute(
                "SELECT d.stix_id, d.technique_id, d.name, d.tactics, d.title_sha256,"
                " d.bundle_sha256 "
                "FROM stix_fts f JOIN stix_docs d ON f.stix_id = d.stix_id "
                "WHERE stix_fts MATCH ? LIMIT ?",
                (f'"{safe_kw}"', limit),
            ).fetchall()
        else:
            rows = self._conn.execute(
                "SELECT stix_id, technique_id, name, tactics, title_sha256, bundle_sha256 "
                "FROM stix_docs LIMIT ?",
                (limit,),
            ).fetchall()
        return [
            StixHit(
                stix_id=r[0],
                technique_id=r[1],
                name=r[2],
                tactics=tuple(t for t in r[3].split(",") if t),
                title_sha256=r[4],
                bundle_sha256=r[5],
            )
            for r in rows
        ]
