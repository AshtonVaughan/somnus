"""pwntools adapter: ELF/PE inspection, ROP gadgets, exploit primitives."""
from __future__ import annotations

import uuid
from typing import Any

from somnus.adapters.base import Adapter, AdapterResult
from somnus.core import Artifact, ArtifactKind, Target


class PwntoolsAdapter(Adapter):
    name = "pwntools"
    description = "ELF parsing, protections, ROP gadgets via pwntools."

    def available(self) -> bool:
        try:
            import pwnlib  # noqa: F401
            return True
        except Exception:
            return False

    def run(self, target: Target, **kwargs: Any) -> AdapterResult:
        if not self.available():
            return AdapterResult(summary="pwntools not available")
        from pwnlib.elf import ELF

        try:
            elf = ELF(str(target.path), checksec=False)
        except Exception as e:
            return AdapterResult(summary=f"pwntools parse failed: {e}")

        info = {
            "arch": elf.arch,
            "bits": elf.bits,
            "endian": elf.endian,
            "pie": bool(elf.pie),
            "nx": bool(elf.execstack) is False,
            "canary": elf.canary,
            "relro": elf.relro or "None",
            "symbols": {k: hex(v) for k, v in list(elf.symbols.items())[:400]},
            "plt": {k: hex(v) for k, v in list(elf.plt.items())[:200]} if elf.plt else {},
            "got": {k: hex(v) for k, v in list(elf.got.items())[:200]} if elf.got else {},
        }
        art = Artifact(
            id=str(uuid.uuid4()),
            target_sha256=target.sha256,
            kind=ArtifactKind.SYMBOLS,
            source_adapter=self.name,
            data=info,
        )
        return self.persist(AdapterResult(
            artifacts=[art],
            summary=f"pwntools parsed {elf.arch} {elf.bits}bit, pie={elf.pie}, canary={elf.canary}",
        ))
