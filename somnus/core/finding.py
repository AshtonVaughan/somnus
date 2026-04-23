"""Normalized finding model. Every adapter produces these."""
from __future__ import annotations

from datetime import datetime, timezone
from enum import Enum
from typing import Any

from pydantic import BaseModel, Field


class Severity(str, Enum):
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class Status(str, Enum):
    SUSPECTED = "suspected"   # LLM or tool flagged it, not verified
    REACHABLE = "reachable"   # symbolic/reachability proof exists
    VERIFIED = "verified"     # crashing input or runtime confirmation
    FALSE_POSITIVE = "false_positive"


class Finding(BaseModel):
    id: str
    target_sha256: str
    kind: str                 # e.g. "stack_bof", "uaf", "format_string", "idor"
    title: str
    description: str
    severity: Severity = Severity.MEDIUM
    status: Status = Status.SUSPECTED
    address: int | None = None
    function: str | None = None
    source_adapter: str       # "ghidra" | "angr" | "frida" | "llm" | ...
    evidence: dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=lambda: datetime.now(timezone.utc))
    verified_at: datetime | None = None
