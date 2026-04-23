"""Artifacts: raw or structured blobs produced by adapters (decompilation, CFG, traces)."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class ArtifactKind(str, Enum):
    DECOMPILATION = "decompilation"
    DISASSEMBLY = "disassembly"
    CFG = "cfg"
    CALL_GRAPH = "call_graph"
    STRINGS = "strings"
    IMPORTS = "imports"
    EXPORTS = "exports"
    SYMBOLS = "symbols"
    TYPES = "types"
    SYMBOLIC_TRACE = "symbolic_trace"
    REACHABILITY = "reachability"
    HOOK_LOG = "hook_log"
    CRASH_INPUT = "crash_input"
    CORE_DUMP = "core_dump"
    POC = "poc"
    NOTE = "note"


class Artifact(BaseModel):
    id: str
    target_sha256: str
    kind: ArtifactKind
    source_adapter: str
    address: int | None = None
    function: str | None = None
    content: str | None = None          # text payload (C code, disasm, notes)
    data: dict[str, Any] | None = None  # structured payload (JSON-serializable)
    blob_path: str | None = None        # path to on-disk blob (binaries, dumps)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
