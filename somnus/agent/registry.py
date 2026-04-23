"""Tool registry: maps tool-use names to adapter methods.

Small LLMs frequently hallucinate tool arguments. We defensively filter every
dispatch against the declared schema, drop unknown keys (never error the model
loop on them), and always strip reserved keys that conflict with positional
params we pass ourselves (`target`, `self`).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable

from somnus.adapters.base import Adapter, AdapterResult
from somnus.core import Target


RESERVED_ARG_KEYS = {"target", "self", "cls"}


def _sanitize_args(args: dict[str, Any], schema: dict) -> tuple[dict[str, Any], list[str]]:
    """Drop keys not declared in schema.properties and any reserved keys.

    Returns (clean_args, dropped_keys). We log dropped keys so the agent loop
    can later surface "your last call used unknown fields X, Y" feedback.
    """
    allowed = set((schema or {}).get("properties", {}).keys())
    clean: dict[str, Any] = {}
    dropped: list[str] = []
    for k, v in (args or {}).items():
        if k in RESERVED_ARG_KEYS:
            dropped.append(k)
            continue
        if allowed and k not in allowed:
            dropped.append(k)
            continue
        clean[k] = v
    return clean, dropped


@dataclass
class ToolSpec:
    name: str
    description: str
    input_schema: dict
    handler: Callable[[Target, dict[str, Any]], AdapterResult]


class ToolRegistry:
    def __init__(self) -> None:
        self._tools: dict[str, ToolSpec] = {}

    def register(self, spec: ToolSpec) -> None:
        self._tools[spec.name] = spec

    def register_adapter(self, adapter: Adapter, tool_name: str, description: str,
                         schema: dict, method: str = "run") -> None:
        fn = getattr(adapter, method)

        def handler(target: Target, args: dict[str, Any]) -> AdapterResult:
            return fn(target, **args)

        self.register(ToolSpec(
            name=tool_name,
            description=description,
            input_schema=schema,
            handler=handler,
        ))

    def tool_specs(self) -> list[dict]:
        return [
            {"name": t.name, "description": t.description, "input_schema": t.input_schema}
            for t in self._tools.values()
        ]

    def dispatch(self, name: str, target: Target, args: dict[str, Any]) -> AdapterResult:
        if name not in self._tools:
            return AdapterResult(summary=f"unknown tool: {name}")
        spec = self._tools[name]
        clean, dropped = _sanitize_args(args, spec.input_schema)
        result = spec.handler(target, clean)
        if dropped:
            note = f" (ignored invalid args: {', '.join(dropped)})"
            result.summary = (result.summary or "") + note
        return result
