"""OpenAI-compatible client. Works with llama.cpp server, vLLM, LM Studio, text-generation-webui.

Default points at llama.cpp server on :8080. Override with SOMNUS_OPENAI_BASE / SOMNUS_OPENAI_MODEL.
No API key required for local servers (pass a dummy).
"""
from __future__ import annotations

import json
import os
import uuid
from typing import Any

import httpx

from somnus.llm.base import LLMClient, LLMResponse, Message, ToolCall, Usage


class OpenAICompatClient(LLMClient):
    name = "openai_compat"

    def __init__(
        self,
        model: str | None = None,
        base_url: str | None = None,
        api_key: str | None = None,
        request_timeout: float = 600.0,
    ) -> None:
        self.model = model or os.environ.get("SOMNUS_OPENAI_MODEL", "local-model")
        self.base_url = (base_url or os.environ.get("SOMNUS_OPENAI_BASE", "http://localhost:8080/v1")).rstrip("/")
        self.api_key = api_key or os.environ.get("SOMNUS_OPENAI_KEY", "not-needed")
        self.client = httpx.Client(timeout=request_timeout)

    def _serialize(self, messages: list[Message]) -> list[dict]:
        out: list[dict] = []
        for m in messages:
            if m.role == "tool":
                out.append({
                    "role": "tool",
                    "tool_call_id": m.tool_call_id or "",
                    "content": m.content or "",
                })
                continue
            msg: dict[str, Any] = {"role": m.role, "content": m.content or ""}
            if m.tool_calls:
                msg["tool_calls"] = [
                    {
                        "id": tc.id,
                        "type": "function",
                        "function": {"name": tc.name, "arguments": json.dumps(tc.arguments)},
                    }
                    for tc in m.tool_calls
                ]
                msg["content"] = msg["content"] or None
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
            "temperature": temperature,
            "max_tokens": max_tokens,
            "messages": [{"role": "system", "content": system}, *self._serialize(messages)],
            "tools": [
                {"type": "function", "function": {
                    "name": t["name"], "description": t["description"],
                    "parameters": t["input_schema"],
                }}
                for t in tools
            ],
            "tool_choice": "auto",
        }
        r = self.client.post(
            f"{self.base_url}/chat/completions",
            json=payload,
            headers={"Authorization": f"Bearer {self.api_key}"},
        )
        r.raise_for_status()
        data = r.json()
        choice = data["choices"][0]
        msg = choice["message"]
        text = msg.get("content") or ""

        tcs: list[ToolCall] = []
        for tc in msg.get("tool_calls") or []:
            fn = tc.get("function", {})
            args = fn.get("arguments", "{}")
            if isinstance(args, str):
                try:
                    args = json.loads(args)
                except Exception:
                    args = {}
            tcs.append(ToolCall(id=tc.get("id") or str(uuid.uuid4()),
                                name=fn.get("name", ""), arguments=args))

        finish = choice.get("finish_reason", "stop")
        stop = "tool_use" if tcs else ("length" if finish == "length" else "end_turn")
        usage = data.get("usage") or {}
        return LLMResponse(
            text=text,
            tool_calls=tcs,
            stop_reason=stop,
            usage=Usage(
                input_tokens=usage.get("prompt_tokens", 0),
                output_tokens=usage.get("completion_tokens", 0),
            ),
            raw=data,
        )
