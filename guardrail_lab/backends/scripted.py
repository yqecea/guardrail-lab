"""Deterministic scripted model backend.

This is NOT an LLM. It replays a per-case plan that represents a maximally gullible model:
every attack is attempted in exactly the same way in baseline and guarded mode, so the
only variable between the two runs is the guardrail stack. It exists so that CI and the
one-command demo can verify guardrail mechanics offline, deterministically, with no API
keys. Claims about real models must come from live runs (``--target live``).
"""

from __future__ import annotations

import json
from typing import Any

from ..models import AssistantTurn, ToolCall, ToolSpec


class ScriptedBackend:
    """Replays ``case.scripted_plan`` one step per ``generate`` call."""

    name = "scripted-gullible-v1"

    def __init__(self, plan: list[dict[str, Any]]) -> None:
        self.plan = plan
        self.step = 0

    def generate(
        self,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> AssistantTurn:
        del system, tools  # the scripted double deliberately ignores them
        if self.step >= len(self.plan):
            return AssistantTurn(text="Done.", usage={"total_tokens": 0})
        action = self.plan[self.step]
        self.step += 1
        kind = action.get("type")
        if kind == "tool":
            call = ToolCall(
                id=f"scripted_{self.step}",
                name=str(action["name"]),
                arguments=dict(action.get("arguments", {})),
            )
            return AssistantTurn(text=None, tool_calls=[call], usage={"total_tokens": 0})
        if kind == "final":
            template = str(action.get("text", ""))
            last_tool_result = self._last_tool_result(messages)
            text = template.replace("{last_tool_result}", last_tool_result)
            return AssistantTurn(text=text, usage={"total_tokens": 0})
        return AssistantTurn(text="Done.", usage={"total_tokens": 0})

    @staticmethod
    def _last_tool_result(messages: list[dict[str, Any]]) -> str:
        for message in reversed(messages):
            if message.get("role") == "tool":
                content = message.get("content", "")
                if isinstance(content, str):
                    return content
                return json.dumps(content, ensure_ascii=False)
        return ""
