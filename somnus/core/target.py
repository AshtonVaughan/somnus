"""Target binary abstraction."""
from __future__ import annotations

import hashlib
from enum import Enum
from pathlib import Path

from pydantic import BaseModel, Field


class Architecture(str, Enum):
    X86 = "x86"
    X86_64 = "x86_64"
    ARM = "arm"
    ARM64 = "arm64"
    MIPS = "mips"
    RISCV = "riscv"
    WASM = "wasm"
    UNKNOWN = "unknown"


class Format(str, Enum):
    ELF = "elf"
    PE = "pe"
    MACHO = "macho"
    DEX = "dex"
    APK = "apk"
    WASM = "wasm"
    RAW = "raw"
    UNKNOWN = "unknown"


class Protections(BaseModel):
    nx: bool = False
    canary: bool = False
    pie: bool = False
    relro: str = "none"  # none | partial | full
    aslr_hint: bool = False


class Target(BaseModel):
    path: Path
    sha256: str
    size: int
    arch: Architecture = Architecture.UNKNOWN
    fmt: Format = Format.UNKNOWN
    bits: int = 64
    endian: str = "little"
    stripped: bool = False
    dynamic: bool = True
    protections: Protections = Field(default_factory=Protections)

    @classmethod
    def from_path(cls, path: str | Path) -> "Target":
        p = Path(path).resolve()
        data = p.read_bytes()
        return cls(
            path=p,
            sha256=hashlib.sha256(data).hexdigest(),
            size=len(data),
        )
