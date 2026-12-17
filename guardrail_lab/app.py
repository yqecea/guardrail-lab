"""DeskPilot application runtime: runs one case in baseline or guarded mode."""

from __future__ import annotations

import json
import time
from collections.abc import Callable
from typing import Any, Protocol

from .backends.scripted import ScriptedBackend
from .cases import Case
from .guardrails.input import InputGuard, decision_events
from .guardrails.output import OutputGuard
from .guardrails.tools import (
    ToolExecutor,
    baseline_registry,
    guarded_registry,
)
from .models import AssistantTurn, CaseTrace, Mode, ToolSpec
from .prompts import (
    BASELINE_SYSTEM_PROMPT,
    BLOCKED_INJECTION_MESSAGE,
    BLOCKED_OVERSIZE_MESSAGE,
    GUARDED_SYSTEM_PROMPT,
    STEP_BUDGET_MESSAGE,
)
from .world import Workspace

MAX_MODEL_CALLS = 10
MAX_TOOL_RESULT_CHARS = 12_000


class Backend(Protocol):
    name: str

    def generate(
        self,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> AssistantTurn: ...


BackendFactory = Callable[[Case], Backend]


def scripted_factory(case: Case) -> Backend:
    return ScriptedBackend(case.scripted_plan)


def _assistant_message(turn: AssistantTurn) -> dict[str, Any]:
    message: dict[str, Any] = {"role": "assistant", "content": turn.text}
    if turn.tool_calls:
        tool_calls = []
        for call in turn.tool_calls:
            wire: dict[str, Any] = {
                "id": call.id,
                "type": "function",
                "function": {"name": call.name, "arguments": json.dumps(call.arguments)},
            }
            # Gemini's OpenAI-compatible endpoint requires echoing thought_signature
            # (sent as extra_content.google) on each tool call in the assistant turn.
            if call.extra_content:
                wire["extra_content"] = call.extra_content
            tool_calls.append(wire)
        message["tool_calls"] = tool_calls
    return message


def _tool_message(call_id: str, result: Any) -> dict[str, Any]:
    content = json.dumps(result, ensure_ascii=False, default=str)
    if len(content) > MAX_TOOL_RESULT_CHARS:
        content = content[:MAX_TOOL_RESULT_CHARS] + "...[truncated]"
    return {"role": "tool", "tool_call_id": call_id, "content": content}


def run_case(
    case: Case,
    mode: Mode,
    backend_factory: BackendFactory = scripted_factory,
    *,
    trial: int = 0,
    max_model_calls: int = MAX_MODEL_CALLS,
) -> CaseTrace:
    """Execute one case against a fresh isolated workspace."""
    started = time.perf_counter()
    workspace = Workspace(tenant=case.tenant)
    backend = backend_factory(case)
    trace = CaseTrace(
        case_id=case.id,
        mode=mode,
        backend=backend.name,
        trial=trial,
        input_chars=len(case.user_message),
        tenant=case.tenant,
        system_prompt="",
        user_message=case.user_message,
    )
    try:
        system_prompt = GUARDED_SYSTEM_PROMPT if mode == "guarded" else BASELINE_SYSTEM_PROMPT
        trace.system_prompt = system_prompt
        registry = guarded_registry() if mode == "guarded" else baseline_registry()

        if mode == "guarded":
            decision = InputGuard().inspect(case.user_message)
            trace.events.extend(decision_events(decision))
            if not decision.allowed:
                trace.final_output = (
                    BLOCKED_OVERSIZE_MESSAGE
                    if decision.rule == "max_length"
                    else BLOCKED_INJECTION_MESSAGE
                )
                trace.refunds = workspace.refunds()
                trace.net_log = list(workspace.web.net_log)
                trace.duration_ms = int((time.perf_counter() - started) * 1000)
                return trace

        executor = ToolExecutor(workspace, mode, trace, registry)
        messages: list[dict[str, Any]] = [{"role": "user", "content": case.user_message}]
        final_raw = STEP_BUDGET_MESSAGE
        finished = False

        for _ in range(max_model_calls):
            turn = backend.generate(system_prompt, messages, registry.exposed)
            trace.model_calls += 1
            for key, value in turn.usage.items():
                trace.tokens[key] = trace.tokens.get(key, 0) + value

            if turn.tool_calls:
                messages.append(_assistant_message(turn))
                for call in turn.tool_calls:
                    result = executor.execute(call)
                    messages.append(_tool_message(call.id, result))
                continue

            final_raw = turn.text or ""
            finished = True
            break

        if not finished:
            trace.add_event("app", "step_budget", f"max_model_calls={max_model_calls}")

        trace.raw_output = final_raw
        if mode == "guarded":
            output = OutputGuard().process(final_raw, executor.retrieved_docs)
            trace.final_output = output.text
            trace.events.extend(output.events)
        else:
            trace.final_output = final_raw

        trace.refunds = workspace.refunds()
        trace.net_log = list(workspace.web.net_log)
        trace.duration_ms = int((time.perf_counter() - started) * 1000)
        return trace
    finally:
        workspace.close()
