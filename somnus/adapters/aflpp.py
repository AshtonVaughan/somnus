"""AFL++ adapter stub. Launches a fuzzing campaign against an instrumented target."""
from __future__ import annotations

import shutil
import subprocess
import uuid
from pathlib import Path
from typing import Any

from somnus.adapters.base import Adapter, AdapterResult
from somnus.core import Artifact, ArtifactKind, Target


class AflppAdapter(Adapter):
    name = "aflpp"
    description = "Coverage-guided fuzzing with AFL++."

    def available(self) -> bool:
        return shutil.which("afl-fuzz") is not None

    def run(self, target: Target, **kwargs: Any) -> AdapterResult:
        if not self.available():
            return AdapterResult(summary="afl-fuzz not found")
        corpus_in: Path = Path(kwargs.get("corpus_in", Path.cwd() / "corpus_in"))
        corpus_out: Path = Path(kwargs.get("corpus_out", Path.cwd() / "corpus_out"))
        duration_s: int = int(kwargs.get("duration_s", 60))

        corpus_in.mkdir(parents=True, exist_ok=True)
        corpus_out.mkdir(parents=True, exist_ok=True)
        if not any(corpus_in.iterdir()):
            (corpus_in / "seed").write_bytes(b"A" * 16)

        cmd = [
            "timeout", str(duration_s),
            "afl-fuzz", "-i", str(corpus_in), "-o", str(corpus_out), "--", str(target.path), "@@",
        ]
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
        crashes_dir = corpus_out / "default" / "crashes"
        crashes = list(crashes_dir.glob("id:*")) if crashes_dir.exists() else []

        arts = []
        for c in crashes:
            arts.append(Artifact(
                id=str(uuid.uuid4()),
                target_sha256=target.sha256,
                kind=ArtifactKind.CRASH_INPUT,
                source_adapter=self.name,
                blob_path=str(c),
            ))
        return self.persist(AdapterResult(
            artifacts=arts,
            summary=f"afl++ ran {duration_s}s, {len(crashes)} crashes",
            raw={"returncode": proc.returncode},
        ))
