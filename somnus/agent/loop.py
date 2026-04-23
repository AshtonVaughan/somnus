"""Agent loop: local LLM driving the adapter registry via normalized tool-use protocol."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Callable

from somnus.agent.preview import build_preview
from somnus.agent.registry import ToolRegistry
from somnus.core import Budget, Store, Target
from somnus.llm.base import LLMClient, Message


SYSTEM_PROMPT_PATH = Path(__file__).resolve().parents[2] / "prompts" / "system.md"


EventCallback = Callable[[dict[str, Any]], None]


class AgentLoop:
    """Provider-agnostic loop. Uses any LLMClient (Ollama, llama.cpp, vLLM, LM Studio).

    If `on_event` is provided, the loop emits events in real time. Event types:
      - step_start: {step}
      - assistant:  {step, text, tool_calls: [{name, args}]}
      - tool_call:  {step, name, args, id}
      - tool_result: {step, name, summary, artifacts_count, findings_count, error}
      - done:       {steps, final, status}
      - budget:     {reason, steps}
    """

    def __init__(
        self,
        llm: LLMClient,
        registry: ToolRegistry,
        store: Store,
        budget: Budget | None = None,
        max_steps: int = 40,
        on_event: EventCallback | None = None,
    ) -> None:
        self.llm = llm
        self.registry = registry
        self.store = store
        self.budget = budget or Budget()
        self.max_steps = max_steps
        self.on_event = on_event or (lambda _e: None)

    def _system_prompt(self, target: Target) -> str:
        base = SYSTEM_PROMPT_PATH.read_text(encoding="utf-8") if SYSTEM_PROMPT_PATH.exists() else ""
        return (
            base
            + f"\n\nTarget: {target.path.name} "
            + f"({target.arch.value}, {target.fmt.value}, sha256={target.sha256[:12]})"
        )

    def run(self, target: Target, goal: str) -> dict[str, Any]:
        tools = self.registry.tool_specs()
        messages: list[Message] = [Message(role="user", content=goal)]
        steps = 0
        transcript: list[dict] = []

        while steps < self.max_steps:
            exhausted, reason = self.budget.exhausted()
            if exhausted:
                self.on_event({"type": "budget", "reason": reason, "steps": steps})
                return {"status": "budget_exhausted", "reason": reason, "steps": steps,
                        "transcript": transcript}

            self.on_event({"type": "step_start", "step": steps})

            resp = self.llm.chat(
                system=self._system_prompt(target),
                messages=messages,
                tools=tools,
            )
            self.budget.record(
                tokens_in=resp.usage.input_tokens,
                tokens_out=resp.usage.output_tokens,
            )

            step_record = {
                "step": steps, "text": resp.text,
                "tool_calls": [{"name": tc.name, "args": tc.arguments} for tc in resp.tool_calls],
                "stop": resp.stop_reason,
            }
            transcript.append(step_record)
            self.on_event({"type": "assistant", **step_record})

            messages.append(Message(
                role="assistant",
                content=resp.text or None,
                tool_calls=resp.tool_calls,
            ))

            if resp.stop_reason != "tool_use" or not resp.tool_calls:
                self.on_event({"type": "done", "status": "done", "steps": steps, "final": resp.text})
                return {"status": "done", "steps": steps, "final": resp.text,
                        "transcript": transcript}

            for tc in resp.tool_calls:
                self.budget.record(tool_call=True)
                self.on_event({"type": "tool_call", "step": steps,
                               "name": tc.name, "args": tc.arguments, "id": tc.id})
                err = None
                try:
                    result = self.registry.dispatch(tc.name, target, tc.arguments)
                    payload = {
                        "summary": result.summary,
                        "artifacts": len(result.artifacts),
                        "findings": [f.model_dump(mode="json") for f in result.findings],
                        # Surface actual content so small LLMs can reason on real data
                        # instead of hallucinating from counts alone.
                        "preview": build_preview(result.artifacts),
                    }
                    content = json.dumps(payload)[:30_000]
                    self.on_event({
                        "type": "tool_result", "step": steps, "name": tc.name,
                        "summary": result.summary,
                        "artifacts_count": len(result.artifacts),
                        "findings_count": len(result.findings),
                        "error": None,
                    })
                except Exception as e:
                    err = str(e)
                    content = json.dumps({"error": err, "tool": tc.name})
                    self.on_event({
                        "type": "tool_result", "step": steps, "name": tc.name,
                        "summary": f"ERROR: {err}",
                        "artifacts_count": 0, "findings_count": 0, "error": err,
                    })
                messages.append(Message(
                    role="tool",
                    content=content,
                    tool_call_id=tc.id,
                ))

            steps += 1

        self.on_event({"type": "done", "status": "max_steps", "steps": steps, "final": ""})
        return {"status": "max_steps", "steps": steps, "transcript": transcript}
