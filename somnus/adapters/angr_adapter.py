"""angr adapter: CFG extraction and symbolic reachability."""
from __future__ import annotations

import uuid
from typing import Any

from somnus.adapters.base import Adapter, AdapterResult
from somnus.core import Artifact, ArtifactKind, Target


class AngrAdapter(Adapter):
    name = "angr"
    description = "Symbolic execution, CFG, and reachability via angr."

    def available(self) -> bool:
        try:
            import angr  # noqa: F401
            return True
        except Exception:
            return False

    def cfg(self, target: Target, fast: bool = True) -> AdapterResult:
        import angr
        proj = angr.Project(str(target.path), auto_load_libs=False)
        cfg = proj.analyses.CFGFast() if fast else proj.analyses.CFGEmulated()
        nodes = [{"addr": hex(n.addr), "name": n.name, "size": n.size or 0} for n in cfg.graph.nodes]
        edges = [{"src": hex(u.addr), "dst": hex(v.addr)} for u, v in cfg.graph.edges]
        art = Artifact(
            id=str(uuid.uuid4()),
            target_sha256=target.sha256,
            kind=ArtifactKind.CFG,
            source_adapter=self.name,
            data={"nodes": nodes, "edges": edges, "count": len(nodes)},
        )
        return self.persist(AdapterResult(artifacts=[art], summary=f"cfg: {len(nodes)} nodes"))

    def reachable(self, target: Target, addr: int, timeout: int = 60) -> AdapterResult:
        import angr
        proj = angr.Project(str(target.path), auto_load_libs=False)
        state = proj.factory.entry_state()
        simgr = proj.factory.simulation_manager(state)
        simgr.explore(find=addr, num_find=1)
        found = bool(simgr.found)
        art = Artifact(
            id=str(uuid.uuid4()),
            target_sha256=target.sha256,
            kind=ArtifactKind.REACHABILITY,
            source_adapter=self.name,
            address=addr,
            data={"reachable": found, "input": simgr.found[0].posix.dumps(0).hex() if found else None},
        )
        return self.persist(AdapterResult(artifacts=[art], summary=f"reachable({hex(addr)})={found}"))

    def run(self, target: Target, **kwargs: Any) -> AdapterResult:
        mode = kwargs.get("mode", "cfg")
        if mode == "cfg":
            return self.cfg(target, fast=kwargs.get("fast", True))
        if mode == "reachable":
            return self.reachable(target, addr=kwargs["addr"], timeout=kwargs.get("timeout", 60))
        return AdapterResult(summary=f"unknown mode: {mode}")
