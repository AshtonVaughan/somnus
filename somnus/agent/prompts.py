"""Tool schema definitions.

All schemas use `additionalProperties: false` so tool-use-trained models stop
inventing arguments like `target`, `file`, `sha256`. The dispatcher also
sanitizes args at runtime as a second line of defense.
"""
from __future__ import annotations


RIZIN_TRIAGE_SCHEMA = {
    "type": "object",
    "properties": {},
    "additionalProperties": False,
    "description": "No arguments. Returns strings, imports, exports, symbols.",
}

PWNTOOLS_CHECKSEC_SCHEMA = {
    "type": "object",
    "properties": {},
    "additionalProperties": False,
    "description": "No arguments. Returns arch, bits, protections, PLT/GOT.",
}

GHIDRA_DECOMP_SCHEMA = {
    "type": "object",
    "properties": {
        "timeout": {"type": "integer", "description": "Seconds before abort. Default 1800."},
    },
    "additionalProperties": False,
}

GHIDRA_DECOMP_FUNCTION_SCHEMA = {
    "type": "object",
    "properties": {
        "name": {"type": "string",
                 "description": "Function name (e.g. 'pwnme'). Get from preview.decompilation.interesting[].name."},
    },
    "required": ["name"],
    "additionalProperties": False,
}

ANGR_CFG_SCHEMA = {
    "type": "object",
    "properties": {
        "fast": {"type": "boolean", "default": True,
                 "description": "CFGFast vs CFGEmulated. Default true."},
    },
    "additionalProperties": False,
}

ANGR_REACHABLE_SCHEMA = {
    "type": "object",
    "properties": {
        "addr": {"type": "integer",
                 "description": "Address (as integer) to prove reachable from entry."},
        "timeout": {"type": "integer", "default": 60},
    },
    "required": ["addr"],
    "additionalProperties": False,
}

QEMU_RUN_SCHEMA = {
    "type": "object",
    "properties": {
        "stdin": {"type": "string", "description": "Hex-encoded stdin bytes."},
        "args": {"type": "array", "items": {"type": "string"}},
        "timeout": {"type": "number", "default": 10.0},
    },
    "additionalProperties": False,
}

FRIDA_HOOK_SCHEMA = {
    "type": "object",
    "properties": {
        "script": {"type": "string", "description": "Frida JS agent source."},
        "args": {"type": "array", "items": {"type": "string"}},
        "timeout": {"type": "number", "default": 10.0},
    },
    "required": ["script"],
    "additionalProperties": False,
}

AFLPP_SCHEMA = {
    "type": "object",
    "properties": {
        "corpus_in": {"type": "string"},
        "corpus_out": {"type": "string"},
        "duration_s": {"type": "integer", "default": 60},
    },
    "additionalProperties": False,
}
