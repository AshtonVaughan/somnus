"""rizin adapter via r2pipe. Fast triage: strings, imports, symbols, disasm."""
from __future__ import annotations

import uuid
from typing import Any

from somnus.adapters.base import Adapter, AdapterResult
from somnus.core import Artifact, ArtifactKind, Target


class RizinAdapter(Adapter):
    name = "rizin"
    description = "Fast triage via rizin/radare2 through r2pipe."

    def available(self) -> bool:
        try:
            import r2pipe  # noqa: F401
        except Exception:
            return False
        import shutil
        # r2pipe tries these binaries in order. At least one must be on PATH.
        return any(shutil.which(b) for b in ("rizin", "rz", "radare2", "r2"))

    def run(self, target: Target, **kwargs: Any) -> AdapterResult:
        if not self.available():
            return AdapterResult(summary="rizin/radare2 not on PATH")
        import r2pipe
        import shutil
        # Prefer rizin (rz) if installed; r2pipe defaults to radare2.
        rz_bin = shutil.which("rizin") or shutil.which("rz")
        kwargs_open = {"flags": ["-2"]}
        if rz_bin:
            kwargs_open["radare2home"] = rz_bin
        try:
            r2 = r2pipe.open(str(target.path), **kwargs_open)
        except Exception as e:
            return AdapterResult(summary=f"rizin open failed: {e}")
        try:
            r2.cmd("aaa")
            info = r2.cmdj("ij") or {}
            strings = r2.cmdj("izj") or []
            imports = r2.cmdj("iij") or []
            exports = r2.cmdj("iEj") or []
            symbols = r2.cmdj("isj") or []
        finally:
            r2.quit()

        artifacts = [
            Artifact(
                id=str(uuid.uuid4()), target_sha256=target.sha256, source_adapter=self.name,
                kind=ArtifactKind.STRINGS, data={"strings": strings[:2000]},
            ),
            Artifact(
                id=str(uuid.uuid4()), target_sha256=target.sha256, source_adapter=self.name,
                kind=ArtifactKind.IMPORTS, data={"imports": imports},
            ),
            Artifact(
                id=str(uuid.uuid4()), target_sha256=target.sha256, source_adapter=self.name,
                kind=ArtifactKind.EXPORTS, data={"exports": exports},
            ),
            Artifact(
                id=str(uuid.uuid4()), target_sha256=target.sha256, source_adapter=self.name,
                kind=ArtifactKind.SYMBOLS, data={"symbols": symbols, "info": info},
            ),
        ]
        return self.persist(AdapterResult(
            artifacts=artifacts,
            summary=f"rizin triage: {len(strings)} strings, {len(imports)} imports, {len(symbols)} symbols",
        ))
