"""Adapter base class. Every tool integration subclasses this."""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any

from somnus.core import Artifact, Finding, Store, Target


@dataclass
class AdapterResult:
    artifacts: list[Artifact] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    summary: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


class Adapter(ABC):
    """Thin wrapper over an external RE tool. Adapters are stateless w.r.t. one call."""

    name: str = "base"
    description: str = ""

    def __init__(self, store: Store) -> None:
        self.store = store

    @abstractmethod
    def available(self) -> bool:
        """Check whether the underlying tool is installed and reachable."""

    @abstractmethod
    def run(self, target: Target, **kwargs: Any) -> AdapterResult:
        """Run the tool against a target. Persist artifacts/findings to store."""

    # Convenience -----------------------------------------------------------
    def persist(self, result: AdapterResult) -> AdapterResult:
        for a in result.artifacts:
            self.store.add_artifact(a)
        for f in result.findings:
            self.store.add_finding(f)
        return result
