"""Build compact, LLM-friendly previews from adapter artifacts.

Small local models can't reason on raw tool output, and they can't see artifact
blobs stored in SQLite. This module extracts the useful signal from each
artifact kind and returns a JSON-serializable dict small enough to fit inline
in the tool_result message.
"""
from __future__ import annotations

from typing import Any

from somnus.core import Artifact
from somnus.core.artifact import ArtifactKind


DANGEROUS_IMPORTS = {
    "strcpy", "strcat", "sprintf", "vsprintf", "gets", "scanf", "fscanf",
    "memcpy", "memmove", "bcopy", "strncpy", "strncat", "snprintf",
    "fgets", "read", "recv", "recvfrom",
    "system", "popen", "execve", "execl", "execlp", "execv", "execvp",
    "printf", "fprintf",
}

INTERESTING_SYMBOLS = {
    "main", "pwnme", "ret2win", "win", "flag", "vuln", "shell", "backdoor",
    "check_login", "auth", "decrypt", "encrypt", "handle_", "parse_",
}


def _preview_strings(art: Artifact) -> dict[str, Any]:
    strs = (art.data or {}).get("strings", []) or []
    # rizin returns list of {string, vaddr, length, type, ...}
    picked: list[str] = []
    for s in strs[:400]:
        txt = s.get("string") if isinstance(s, dict) else str(s)
        if not txt:
            continue
        if len(txt) >= 4 and len(txt) <= 200:
            picked.append(txt)
    return {"count": len(strs), "sample": picked[:40]}


def _preview_imports(art: Artifact) -> dict[str, Any]:
    imps = (art.data or {}).get("imports", []) or []
    names: list[str] = []
    for i in imps:
        if isinstance(i, dict):
            nm = i.get("name") or i.get("realname") or ""
        else:
            nm = str(i)
        if nm:
            names.append(nm)
    dangerous = [n for n in names if n.split("@")[0].lstrip("_") in DANGEROUS_IMPORTS]
    return {"count": len(names), "all": names[:80], "dangerous": dangerous}


def _preview_symbols(art: Artifact) -> dict[str, Any]:
    d = art.data or {}
    syms = d.get("symbols") or d.get("plt") or {}
    if isinstance(syms, dict):
        names = list(syms.keys())
    else:
        names = [s.get("name", "") if isinstance(s, dict) else str(s) for s in syms]
    names = [n for n in names if n]
    interesting = [n for n in names if any(k in n.lower() for k in INTERESTING_SYMBOLS)]
    info = d.get("info") or {}
    return {
        "count": len(names),
        "interesting": interesting[:40],
        "arch": info.get("arch") or info.get("machine"),
        "bits": info.get("bits"),
    }


def _preview_pwntools(art: Artifact) -> dict[str, Any]:
    d = art.data or {}
    syms = d.get("symbols") or {}
    plt = d.get("plt") or {}
    got = d.get("got") or {}
    names = list(syms.keys())
    interesting = [n for n in names if any(k in n.lower() for k in INTERESTING_SYMBOLS)]
    return {
        "arch": d.get("arch"), "bits": d.get("bits"),
        "pie": d.get("pie"), "nx": d.get("nx"),
        "canary": d.get("canary"), "relro": d.get("relro"),
        "plt_imports": list(plt.keys())[:40],
        "got_entries": list(got.keys())[:40],
        "interesting_symbols": {n: syms[n] for n in interesting[:30]},
    }


def _preview_decompilation(arts: list[Artifact]) -> dict[str, Any]:
    fns = []
    for a in arts:
        sig = (a.data or {}).get("signature")
        size = (a.data or {}).get("size")
        fns.append({
            "name": a.function, "addr": hex(a.address) if a.address else None,
            "size": size, "signature": sig,
        })
    # If an adapter sends a single function's decompilation, include its code.
    sole_code = None
    sole_name = None
    if len(arts) == 1 and arts[0].content:
        sole_name = arts[0].function
        sole_code = (arts[0].content or "")[:8000]
    interesting = [
        f for f in fns
        if f["name"] and any(k in f["name"].lower() for k in INTERESTING_SYMBOLS)
    ]
    out: dict[str, Any] = {
        "total_functions": len(fns),
        "interesting": interesting[:30],
        "sample": fns[:40],
    }
    if sole_code:
        out["code"] = {"function": sole_name, "c": sole_code}
    return out


def _preview_cfg(art: Artifact) -> dict[str, Any]:
    d = art.data or {}
    return {
        "nodes": d.get("count", 0),
        "sample_nodes": (d.get("nodes") or [])[:20],
    }


def build_preview(artifacts: list[Artifact]) -> dict[str, Any]:
    """Fold adapter artifacts into a compact preview for the LLM."""
    if not artifacts:
        return {}
    preview: dict[str, Any] = {}

    # Group by kind; decompilation is special (one artifact per function)
    by_kind: dict[ArtifactKind, list[Artifact]] = {}
    for a in artifacts:
        by_kind.setdefault(a.kind, []).append(a)

    if ArtifactKind.DECOMPILATION in by_kind:
        preview["decompilation"] = _preview_decompilation(by_kind[ArtifactKind.DECOMPILATION])

    if ArtifactKind.STRINGS in by_kind:
        preview["strings"] = _preview_strings(by_kind[ArtifactKind.STRINGS][0])
    if ArtifactKind.IMPORTS in by_kind:
        preview["imports"] = _preview_imports(by_kind[ArtifactKind.IMPORTS][0])
    if ArtifactKind.EXPORTS in by_kind:
        exp = (by_kind[ArtifactKind.EXPORTS][0].data or {}).get("exports", []) or []
        preview["exports"] = {"count": len(exp),
                              "names": [e.get("name", "") if isinstance(e, dict) else str(e)
                                        for e in exp[:40]]}
    if ArtifactKind.SYMBOLS in by_kind:
        sym_art = by_kind[ArtifactKind.SYMBOLS][0]
        if sym_art.source_adapter == "pwntools":
            preview["checksec"] = _preview_pwntools(sym_art)
        else:
            preview["symbols"] = _preview_symbols(sym_art)
    if ArtifactKind.CFG in by_kind:
        preview["cfg"] = _preview_cfg(by_kind[ArtifactKind.CFG][0])
    if ArtifactKind.REACHABILITY in by_kind:
        preview["reachability"] = by_kind[ArtifactKind.REACHABILITY][0].data

    return preview
