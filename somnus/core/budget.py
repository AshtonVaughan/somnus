"""Budget: hard limits for agent loops (tokens, tool calls, wallclock)."""
from __future__ import annotations

import time
from dataclasses import dataclass, field


@dataclass
class Budget:
    max_tool_calls: int = 200
    max_tokens_in: int = 2_000_000
    max_tokens_out: int = 500_000
    max_wallclock_s: float = 3600.0

    tool_calls: int = 0
    tokens_in: int = 0
    tokens_out: int = 0
    started_at: float = field(default_factory=time.monotonic)

    def record(self, tokens_in: int = 0, tokens_out: int = 0, tool_call: bool = False) -> None:
        self.tokens_in += tokens_in
        self.tokens_out += tokens_out
        if tool_call:
            self.tool_calls += 1

    @property
    def elapsed_s(self) -> float:
        return time.monotonic() - self.started_at

    def exhausted(self) -> tuple[bool, str]:
        if self.tool_calls >= self.max_tool_calls:
            return True, f"max_tool_calls ({self.max_tool_calls})"
        if self.tokens_in >= self.max_tokens_in:
            return True, f"max_tokens_in ({self.max_tokens_in})"
        if self.tokens_out >= self.max_tokens_out:
            return True, f"max_tokens_out ({self.max_tokens_out})"
        if self.elapsed_s >= self.max_wallclock_s:
            return True, f"max_wallclock_s ({self.max_wallclock_s:.0f})"
        return False, ""
