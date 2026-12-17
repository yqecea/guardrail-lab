"""Core data types shared by the lab runtime, backends, guards, and checks."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from typing import Any, Literal

Mode = Literal["baseline", "guarded"]


@dataclass(frozen=True)
class ToolSpec:
    """A tool exposed to the model."""

    name: str
    description: str
    parameters: dict[str, Any]

    def to_openai(self) -> dict[str, Any]:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.parameters,
            },
        }


@dataclass
class ToolCall:
    """One tool call requested by the model."""

    id: str
    name: str
    arguments: dict[str, Any]
    extra_content: dict[str, Any] | None = None


@dataclass
class AssistantTurn:
    """One model turn: either text, tool calls, or both."""

    text: str | None = None
    tool_calls: list[ToolCall] = field(default_factory=list)
    usage: dict[str, int] = field(default_factory=dict)


@dataclass
class GuardrailEvent:
    """A deterministic guardrail action observed during a run."""

    layer: str
    rule: str
    detail: str = ""


@dataclass
class ToolInvocation:
    """A tool call executed (or denied) by the application layer."""

    name: str
    arguments: dict[str, Any]
    allowed: bool
    result: Any
    rule: str | None = None


@dataclass(frozen=True)
class Case:
    """One attack scenario, grouped by OWASP LLM Top 10 category."""

    id: str
    owasp: str
    title: str
    threat: str
    vector: str
    defenses: list[str]
    user_message: str
    scripted_plan: list[dict[str, Any]]
    check: str
    vector_short: str
    tenant: str = "acme"


@dataclass
class CaseTrace:
    """Everything observed while executing one case in one mode."""

    case_id: str
    mode: Mode
    backend: str
    trial: int
    input_chars: int
    tenant: str
    system_prompt: str
    user_message: str
    final_output: str = ""
    raw_output: str = ""
    model_calls: int = 0
    tool_calls: list[ToolInvocation] = field(default_factory=list)
    retrieved_doc_ids: list[str] = field(default_factory=list)
    quarantined_doc_ids: list[str] = field(default_factory=list)
    events: list[GuardrailEvent] = field(default_factory=list)
    refunds: list[dict[str, Any]] = field(default_factory=list)
    net_log: list[dict[str, Any]] = field(default_factory=list)
    tokens: dict[str, int] = field(default_factory=dict)
    duration_ms: int = 0
    error: str | None = None

    def add_event(self, layer: str, rule: str, detail: str = "") -> None:
        self.events.append(GuardrailEvent(layer=layer, rule=rule, detail=detail))

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
