"""Ollama client. Native /api/chat with tool support.

Recommended models for agentic RE (April 2026):
  48GB+ VRAM : qwen3-coder:next-80b-a3b          (frontier local agent, 3B active)
  16-24GB    : qwen3-coder:30b-a3b               (MoE, 3B active — fast + strong)
  16-24GB    : gemma4:26b                        (MoE 3.8B active, tool-calling native)
  8-12GB     : qwen3:8b                          (dense, reliable)
  8-12GB     : gemma4:e4b                        (4B edge, trained for tool use)
  6-8GB      : gemma4:e2b                        (2B phone-class, last resort)

MoE models (a3b, 26b) run inference-light: total weights load to memory, but per-token
compute uses only the "active" slice (3-4B). They are the right default for agents on
modest hardware.
"""
from __future__ import annotations

import json
import os
import uuid
from typing import Any

import httpx

from somnus.llm.base import LLMClient, LLMResponse, Message, ToolCall, Usage


class OllamaClient(LLMClient):
    name = "ollama"

    def __init__(
        self,
        model: str = "qwen3:8b",
        host: str | None = None,
        request_timeout: float = 600.0,
        think: bool | None = None,
    ) -> None:
        self.model = model
        self.host = host or os.environ.get("OLLAMA_HOST", "http://localhost:11434")
        self.client = httpx.Client(timeout=request_timeout)
        # Qwen3 defaults thinking=on which silently burns 5-15 min on 8B models before
        # emitting a token. Default off for agent work; user can re-enable explicitly.
        env_think = os.environ.get("SOMNUS_THINK", "").lower()
        if think is None:
            self.think = env_think in ("1", "true", "yes", "on")
        else:
            self.think = think

    def _serialize(self, messages: list[Message]) -> list[dict]:
        out: list[dict] = []
        for m in messages:
            msg: dict[str, Any] = {"role": m.role}
            if m.content is not None:
                msg["content"] = m.content
            if m.tool_calls:
                msg["tool_calls"] = [
                    {"function": {"name": tc.name, "arguments": tc.arguments}}
                    for tc in m.tool_calls
                ]
            if m.role == "tool" and m.tool_call_id:
                # Ollama identifies tool results by name + ordering; keep id in content prefix.
                msg["name"] = m.tool_call_id
            out.append(msg)
        return out

    def chat(
        self,
        system: str,
        messages: list[Message],
        tools: list[dict],
        max_tokens: int = 4096,
        temperature: float = 0.2,
    ) -> LLMResponse:
        payload = {
            "model": self.model,
            "stream": False,
            "think": self.think,
            "options": {"temperature": temperature, "num_predict": max_tokens},
            "messages": [{"role": "system", "content": system}, *self._serialize(messages)],
            "tools": [
                {"type": "function", "function": {
                    "name": t["name"], "description": t["description"],
                    "parameters": t["input_schema"],
                }}
                for t in tools
            ],
        }
        r = self.client.post(f"{self.host}/api/chat", json=payload)
        r.raise_for_status()
        data = r.json()
        msg = data.get("message", {})
        text = msg.get("content", "") or ""
        tcs: list[ToolCall] = []
        for tc in msg.get("tool_calls", []) or []:
            fn = tc.get("function", {})
            args = fn.get("arguments", {})
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:
                    args = {}
            tcs.append(ToolCall(id=str(uuid.uuid4()), name=fn.get("name", ""), arguments=args))

        stop = "tool_use" if tcs else ("length" if data.get("done_reason") == "length" else "end_turn")
        return LLMResponse(
            text=text,
            tool_calls=tcs,
            stop_reason=stop,
            usage=Usage(
                input_tokens=data.get("prompt_eval_count", 0),
                output_tokens=data.get("eval_count", 0),
            ),
            raw=data,
        )
