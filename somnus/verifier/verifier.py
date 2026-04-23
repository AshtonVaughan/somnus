"""Verification gate. A finding becomes VERIFIED only after this signs off."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import datetime, timezone

from somnus.adapters.qemu import QemuAdapter
from somnus.adapters.angr_adapter import AngrAdapter
from somnus.core import Finding, Status, Store, Target


@dataclass
class VerifyResult:
    ok: bool
    reason: str
    evidence: dict


class Verifier:
    def __init__(self, store: Store) -> None:
        self.store = store
        self.qemu = QemuAdapter(store)
        self.angr = AngrAdapter(store)

    def verify_crash(self, target: Target, finding: Finding, stdin_bytes: bytes) -> VerifyResult:
        """Run target under QEMU with provided input. If it crashes, mark VERIFIED."""
        result = self.qemu.run(target, stdin=stdin_bytes, timeout=10.0)
        art = result.artifacts[0] if result.artifacts else None
        crashed = bool(art and art.data and art.data.get("crashed"))
        if crashed:
            finding.status = Status.VERIFIED
            finding.verified_at = datetime.now(timezone.utc)
            finding.evidence["crash_stdin_hex"] = stdin_bytes.hex()
            finding.evidence["returncode"] = art.data.get("returncode")
            self.store.add_finding(finding)
            return VerifyResult(True, "crashed under qemu", finding.evidence)
        return VerifyResult(False, "no crash", art.data if art else {})

    def verify_reachability(self, target: Target, finding: Finding, addr: int) -> VerifyResult:
        """Use angr to prove the target address is reachable from entry."""
        result = self.angr.reachable(target, addr, timeout=120)
        art = result.artifacts[0] if result.artifacts else None
        reachable = bool(art and art.data and art.data.get("reachable"))
        if reachable:
            if finding.status == Status.SUSPECTED:
                finding.status = Status.REACHABLE
            finding.evidence["reachable_input_hex"] = art.data.get("input")
            self.store.add_finding(finding)
            return VerifyResult(True, "reachable", finding.evidence)
        return VerifyResult(False, "not reachable in budget", art.data if art else {})
