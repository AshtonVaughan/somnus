"""SQLite-backed store for targets, findings, and artifacts."""
from __future__ import annotations

import json
import sqlite3
import uuid
from pathlib import Path
from typing import Iterable

from somnus.core.artifact import Artifact, ArtifactKind
from somnus.core.finding import Finding, Severity, Status
from somnus.core.target import Target


SCHEMA = """
CREATE TABLE IF NOT EXISTS targets (
    sha256 TEXT PRIMARY KEY,
    path TEXT NOT NULL,
    size INTEGER NOT NULL,
    meta_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS findings (
    id TEXT PRIMARY KEY,
    target_sha256 TEXT NOT NULL,
    kind TEXT NOT NULL,
    title TEXT NOT NULL,
    severity TEXT NOT NULL,
    status TEXT NOT NULL,
    source_adapter TEXT NOT NULL,
    address INTEGER,
    function TEXT,
    description TEXT NOT NULL,
    evidence_json TEXT NOT NULL,
    created_at TEXT NOT NULL,
    verified_at TEXT
);

CREATE TABLE IF NOT EXISTS artifacts (
    id TEXT PRIMARY KEY,
    target_sha256 TEXT NOT NULL,
    kind TEXT NOT NULL,
    source_adapter TEXT NOT NULL,
    address INTEGER,
    function TEXT,
    content TEXT,
    data_json TEXT,
    blob_path TEXT,
    created_at TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target_sha256);
CREATE INDEX IF NOT EXISTS idx_artifacts_target ON artifacts(target_sha256);
CREATE INDEX IF NOT EXISTS idx_artifacts_kind ON artifacts(kind);
"""


class Store:
    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.executescript(SCHEMA)
        self.conn.commit()

    # --- targets ---
    def save_target(self, target: Target) -> None:
        self.conn.execute(
            "INSERT OR REPLACE INTO targets (sha256, path, size, meta_json) VALUES (?, ?, ?, ?)",
            (target.sha256, str(target.path), target.size, target.model_dump_json()),
        )
        self.conn.commit()

    # --- findings ---
    def add_finding(self, f: Finding) -> str:
        if not f.id:
            f.id = str(uuid.uuid4())
        self.conn.execute(
            """INSERT INTO findings
               (id, target_sha256, kind, title, severity, status, source_adapter,
                address, function, description, evidence_json, created_at, verified_at)
               VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?)""",
            (
                f.id, f.target_sha256, f.kind, f.title, f.severity.value, f.status.value,
                f.source_adapter, f.address, f.function, f.description,
                json.dumps(f.evidence), f.created_at.isoformat(),
                f.verified_at.isoformat() if f.verified_at else None,
            ),
        )
        self.conn.commit()
        return f.id

    def findings(self, target_sha256: str) -> list[Finding]:
        rows = self.conn.execute(
            "SELECT * FROM findings WHERE target_sha256 = ? ORDER BY created_at",
            (target_sha256,),
        ).fetchall()
        cols = [d[0] for d in self.conn.execute("SELECT * FROM findings LIMIT 0").description]
        out: list[Finding] = []
        for row in rows:
            d = dict(zip(cols, row))
            d["evidence"] = json.loads(d.pop("evidence_json"))
            d["severity"] = Severity(d["severity"])
            d["status"] = Status(d["status"])
            out.append(Finding(**d))
        return out

    # --- artifacts ---
    def add_artifact(self, a: Artifact) -> str:
        if not a.id:
            a.id = str(uuid.uuid4())
        self.conn.execute(
            """INSERT INTO artifacts
               (id, target_sha256, kind, source_adapter, address, function,
                content, data_json, blob_path, created_at)
               VALUES (?,?,?,?,?,?,?,?,?,?)""",
            (
                a.id, a.target_sha256, a.kind.value, a.source_adapter, a.address, a.function,
                a.content, json.dumps(a.data) if a.data else None, a.blob_path,
                a.created_at.isoformat(),
            ),
        )
        self.conn.commit()
        return a.id

    def artifacts(
        self, target_sha256: str, kind: ArtifactKind | None = None
    ) -> list[Artifact]:
        if kind:
            rows = self.conn.execute(
                "SELECT * FROM artifacts WHERE target_sha256 = ? AND kind = ? ORDER BY created_at",
                (target_sha256, kind.value),
            ).fetchall()
        else:
            rows = self.conn.execute(
                "SELECT * FROM artifacts WHERE target_sha256 = ? ORDER BY created_at",
                (target_sha256,),
            ).fetchall()
        cols = [d[0] for d in self.conn.execute("SELECT * FROM artifacts LIMIT 0").description]
        out: list[Artifact] = []
        for row in rows:
            d = dict(zip(cols, row))
            d["data"] = json.loads(d.pop("data_json")) if d["data_json"] else None
            d["kind"] = ArtifactKind(d["kind"])
            out.append(Artifact(**d))
        return out

    def close(self) -> None:
        self.conn.close()
