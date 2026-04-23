"""Ghidra headless adapter.

Caches the Ghidra project per-target-sha on disk. First call analyzes the
binary and dumps decompilation for all functions; subsequent calls reuse the
cached project and optionally decompile a named subset (cheap, 1-2s/function).

Also pattern-matches the decompiled C for classic bug signatures (stack BOF,
format-string, command-injection) so a Finding is persisted even if the LLM
fails to surface one.

Requires: Ghidra installed, GHIDRA_INSTALL_DIR set, JDK 21+.
"""
from __future__ import annotations

import json
import os
import re
import subprocess
import uuid
from pathlib import Path
from typing import Any

from somnus.adapters.base import Adapter, AdapterResult
from somnus.core import Artifact, ArtifactKind, Finding, Severity, Status, Target


# --- Bug-pattern signatures applied to decompiled C ---------------------------
# Each rule: (kind, severity, regex, short_title)
# The regex targets typical Ghidra pseudo-C output for the sink call.
PATTERNS: list[tuple[str, Severity, re.Pattern[str], str]] = [
    ("stack_bof", Severity.HIGH,
     re.compile(r"\bgets\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)"),
     "gets() into stack buffer — unbounded stack BOF"),
    ("stack_bof", Severity.HIGH,
     re.compile(r"\bfgets\s*\([^,]+,\s*(?P<n>\d+|0x[0-9A-Fa-f]+)\s*,"),
     "fgets() into fixed-size stack buffer"),
    ("stack_bof", Severity.HIGH,
     re.compile(r"\b(strcpy|strcat)\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,"),
     "strcpy/strcat into stack buffer — unbounded copy"),
    ("stack_bof", Severity.HIGH,
     re.compile(r"\b(sprintf|vsprintf)\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*,"),
     "sprintf into stack buffer — unbounded format"),
    ("stack_bof", Severity.MEDIUM,
     re.compile(r"\bread\s*\([^,]+,\s*[A-Za-z_][A-Za-z0-9_]*\s*,\s*(?P<n>\d+|0x[0-9A-Fa-f]+)"),
     "read() into local buffer with explicit size — verify bounds vs buffer"),
    ("format_string", Severity.HIGH,
     re.compile(r"\bprintf\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)"),
     "printf(user_input) — format string"),
    ("command_injection", Severity.CRITICAL,
     re.compile(r"\bsystem\s*\(\s*[A-Za-z_][A-Za-z0-9_]*\s*\)"),
     "system() with variable — command injection"),
]


def _analyze_decompilation(target: Target, fn_name: str, addr: int | None,
                           code: str, size: int | None) -> list[Finding]:
    """Apply bug patterns to decompiled C; return Findings."""
    findings: list[Finding] = []
    if not code:
        return findings
    for kind, sev, rx, title in PATTERNS:
        m = rx.search(code)
        if not m:
            continue
        snippet_start = max(0, m.start() - 80)
        snippet_end = min(len(code), m.end() + 80)
        snippet = code[snippet_start:snippet_end].strip()
        findings.append(Finding(
            id=str(uuid.uuid4()),
            target_sha256=target.sha256,
            kind=kind,
            title=f"{title} in {fn_name}",
            description=(
                f"Pattern `{rx.pattern}` matched in decompiled `{fn_name}`. "
                f"Snippet: {snippet}"
            ),
            severity=sev,
            status=Status.SUSPECTED,
            address=addr,
            function=fn_name,
            source_adapter="ghidra",
            evidence={
                "pattern": rx.pattern, "match": m.group(0),
                "snippet": snippet, "function_size": size,
            },
        ))
        # Only first match per function per rule.
    return findings


class GhidraAdapter(Adapter):
    name = "ghidra"
    description = "Static analysis + decompilation via Ghidra headless, with per-target project caching."

    def __init__(self, store) -> None:
        super().__init__(store)
        self.cache_root = Path(".somnus") / "ghidra-projects"

    # ---------- availability ----------
    def available(self) -> bool:
        ghidra = os.environ.get("GHIDRA_INSTALL_DIR")
        if not ghidra:
            return False
        base = Path(ghidra) / "support" / "analyzeHeadless"
        return base.with_suffix(".bat" if os.name == "nt" else "").exists()

    # ---------- paths ----------
    def _project_dir(self, target: Target) -> Path:
        p = self.cache_root / target.sha256[:16]
        p.mkdir(parents=True, exist_ok=True)
        return p

    def _ghidra_headless(self) -> Path:
        ghidra = Path(os.environ["GHIDRA_INSTALL_DIR"])
        return ghidra / "support" / ("analyzeHeadless.bat" if os.name == "nt" else "analyzeHeadless")

    def _script_dir(self) -> Path:
        return Path(__file__).resolve().parents[2] / "scripts"

    # ---------- full decompile (with caching) ----------
    def run(self, target: Target, **kwargs: Any) -> AdapterResult:
        if not self.available():
            return AdapterResult(summary="ghidra not available (GHIDRA_INSTALL_DIR unset)")

        proj_dir = self._project_dir(target)
        proj_name = "somnus"
        rep_file = proj_dir / f"{proj_name}.rep"
        out_file = proj_dir / "decomp.json"

        cmd = [str(self._ghidra_headless()), str(proj_dir), proj_name,
               "-scriptPath", str(self._script_dir()),
               "-postScript", "DumpDecomp.py", str(out_file)]
        if rep_file.exists() or any(proj_dir.glob(f"{proj_name}.*")):
            # Project exists — reuse (no -import).
            cmd += ["-process", target.path.name, "-noanalysis"]
        else:
            cmd += ["-import", str(target.path)]

        try:
            proc = subprocess.run(cmd, capture_output=True, text=True,
                                  timeout=kwargs.get("timeout", 1800))
        except subprocess.TimeoutExpired:
            return AdapterResult(summary="ghidra timed out")

        if not out_file.exists():
            return AdapterResult(
                summary=f"ghidra failed rc={proc.returncode}",
                raw={"stdout": proc.stdout[-4000:], "stderr": proc.stderr[-4000:]},
            )

        payload = json.loads(out_file.read_text(encoding="utf-8"))

        artifacts: list[Artifact] = []
        findings: list[Finding] = []
        for fn in payload.get("functions", []):
            addr = fn.get("address")
            if isinstance(addr, str) and addr.startswith("0x"):
                addr_int = int(addr, 16)
            elif isinstance(addr, int):
                addr_int = addr
            else:
                addr_int = None
            code = fn.get("code", "") or ""
            artifacts.append(Artifact(
                id=str(uuid.uuid4()),
                target_sha256=target.sha256,
                kind=ArtifactKind.DECOMPILATION,
                source_adapter=self.name,
                address=addr_int,
                function=fn.get("name"),
                content=code,
                data={"signature": fn.get("signature"), "size": fn.get("size")},
            ))
            findings.extend(_analyze_decompilation(
                target, fn.get("name", "?"), addr_int, code, fn.get("size"),
            ))

        result = AdapterResult(
            artifacts=artifacts,
            findings=findings,
            summary=(f"ghidra: {len(artifacts)} functions decompiled; "
                     f"{len(findings)} pattern-based findings"),
            raw={"functions": len(artifacts), "findings": len(findings)},
        )
        return self.persist(result)

    # ---------- targeted per-function decompile ----------
    def decompile_function(self, target: Target, name: str, **kwargs: Any) -> AdapterResult:
        """Return the cached decompilation for a single function by name.

        Fast: no Ghidra subprocess. Uses artifacts persisted by `run()`.
        If no cache exists yet, transparently calls `run()` once.
        """
        arts = self.store.artifacts(target.sha256, kind=ArtifactKind.DECOMPILATION)
        arts = [a for a in arts if a.source_adapter == self.name]
        if not arts:
            full = self.run(target, **kwargs)
            if not full.artifacts:
                return full
            arts = [a for a in full.artifacts if a.function]

        match = next((a for a in arts if a.function == name), None)
        if not match:
            names = sorted({a.function for a in arts if a.function})
            return AdapterResult(
                summary=f"function `{name}` not found",
                raw={"available_functions": names[:200]},
            )
        findings = _analyze_decompilation(
            target, match.function or name, match.address,
            match.content or "", (match.data or {}).get("size"),
        )
        # Re-persist findings (idempotent-ish; SQLite allows duplicates, fine for now).
        for f in findings:
            self.store.add_finding(f)
        return AdapterResult(
            artifacts=[match],
            findings=findings,
            summary=(f"decompilation for {name} @ "
                     f"{hex(match.address) if match.address else '?'}; "
                     f"{len(findings)} pattern-based findings"),
            raw={"function": name, "address": match.address,
                 "code_length": len(match.content or "")},
        )
