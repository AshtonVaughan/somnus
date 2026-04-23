"""Provider-agnostic LLM client interface.

Normalized tool-use protocol. All backends (Ollama, llama.cpp, vLLM, LM Studio)
speak this same shape so the agent loop never changes when you swap models.
"""
from __future__ import annotations

from abc import ABC, abstractmethod
from dataclasses import dataclass, field
from typing import Any, Literal


Role = Literal["system", "user", "assistant", "tool"]


@dataclass
class ToolCall:
    id: str
    name: str
    arguments: dict[str, Any]


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0


@dataclass
class LLMResponse:
    text: str                          # assistant text content (may be empty)
    tool_calls: list[ToolCall] = field(default_factory=list)
    stop_reason: str = "end_turn"      # "end_turn" | "tool_use" | "length" | "error"
    usage: Usage = field(default_factory=Usage)
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass
class Message:
    role: Role
    content: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    tool_call_id: str | None = None    # for role="tool" responses


class LLMClient(ABC):
    """Minimal client: one synchronous chat() call that supports tools."""

    name: str = "base"

    @abstractmethod
    def chat(
        self,
        system: str,
        messages: list[Message],
        tools: list[dict],
        max_tokens: int = 4096,
        temperature: float = 0.2,
    ) -> LLMResponse: ...
