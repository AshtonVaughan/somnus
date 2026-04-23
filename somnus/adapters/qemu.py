"""QEMU adapter: run a binary (optionally with a provided input) and capture exit/crash info."""
from __future__ import annotations

import subprocess
import uuid
from pathlib import Path
from typing import Any

from somnus.adapters.base import Adapter, AdapterResult
from somnus.core import Artifact, ArtifactKind, Target


QEMU_USER = {
    "x86_64": "qemu-x86_64",
    "x86": "qemu-i386",
    "arm": "qemu-arm",
    "arm64": "qemu-aarch64",
    "mips": "qemu-mips",
    "riscv": "qemu-riscv64",
}


class QemuAdapter(Adapter):
    name = "qemu"
    description = "User-mode emulation for cross-arch execution and PoC verification."

    def available(self) -> bool:
        import shutil
        return shutil.which("qemu-x86_64") is not None or shutil.which("qemu-aarch64") is not None

    def run(self, target: Target, **kwargs: Any) -> AdapterResult:
        import shutil

        qemu = QEMU_USER.get(target.arch.value, "qemu-x86_64")
        if not shutil.which(qemu):
            return AdapterResult(summary=f"{qemu} not found")

        stdin_input: bytes | None = kwargs.get("stdin")
        args: list[str] = kwargs.get("args", [])
        timeout: float = kwargs.get("timeout", 10.0)

        cmd = [qemu, str(target.path), *args]
        try:
            proc = subprocess.run(
                cmd, input=stdin_input, capture_output=True, timeout=timeout, check=False,
            )
        except subprocess.TimeoutExpired:
            return AdapterResult(summary="qemu timeout")

        crashed = proc.returncode < 0 or proc.returncode in (139, 134, 135, 136)
        art = Artifact(
            id=str(uuid.uuid4()),
            target_sha256=target.sha256,
            kind=ArtifactKind.CRASH_INPUT if crashed else ArtifactKind.NOTE,
            source_adapter=self.name,
            data={
                "returncode": proc.returncode,
                "crashed": crashed,
                "stdout": proc.stdout[-2000:].decode("utf-8", "replace"),
                "stderr": proc.stderr[-2000:].decode("utf-8", "replace"),
            },
        )
        return self.persist(AdapterResult(
            artifacts=[art],
            summary=f"qemu exit={proc.returncode} crashed={crashed}",
        ))
