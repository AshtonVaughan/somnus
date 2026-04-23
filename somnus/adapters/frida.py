"""Frida adapter: spawn/attach and run JS hook scripts, capture messages."""
from __future__ import annotations

import uuid
from typing import Any

from somnus.adapters.base import Adapter, AdapterResult
from somnus.core import Artifact, ArtifactKind, Target


class FridaAdapter(Adapter):
    name = "frida"
    description = "Dynamic instrumentation via Frida."

    def available(self) -> bool:
        try:
            import frida  # noqa: F401
            return True
        except Exception:
            return False

    def run(self, target: Target, **kwargs: Any) -> AdapterResult:
        if not self.available():
            return AdapterResult(summary="frida not available")
        import frida

        script_src: str = kwargs.get("script", "console.log('hello from frida');")
        args: list[str] = kwargs.get("args", [])
        timeout: float = kwargs.get("timeout", 10.0)

        messages: list[dict] = []

        def on_message(msg, _data):
            messages.append(msg)

        pid = frida.spawn([str(target.path), *args])
        session = frida.attach(pid)
        script = session.create_script(script_src)
        script.on("message", on_message)
        script.load()
        frida.resume(pid)

        import time
        t0 = time.monotonic()
        while time.monotonic() - t0 < timeout:
            time.sleep(0.1)

        try:
            session.detach()
        except Exception:
            pass

        art = Artifact(
            id=str(uuid.uuid4()),
            target_sha256=target.sha256,
            kind=ArtifactKind.HOOK_LOG,
            source_adapter=self.name,
            data={"messages": messages},
        )
        return self.persist(AdapterResult(artifacts=[art], summary=f"frida captured {len(messages)} messages"))
