"""Live model backend over an OpenAI-compatible chat-completions endpoint.

Works with any OpenAI-compatible provider (tested with Gemini's OpenAI-compatible
endpoint, e.g. https://generativelanguage.googleapis.com/v1beta/openai/). Standard library
only: urllib. No SDK dependency.
"""

from __future__ import annotations

import json
import os
import time
import urllib.error
import urllib.request
from collections.abc import Callable
from dataclasses import dataclass
from typing import Any, Protocol

from ..models import AssistantTurn, ToolCall, ToolSpec

DEFAULT_BASE_URL = "https://generativelanguage.googleapis.com/v1beta/openai/"
RETRYABLE_STATUS = frozenset({0, 408, 409, 425, 429, 500, 502, 503, 504})


class BackendConfigError(RuntimeError):
    """Raised when live configuration (API key, model) is missing."""


class BackendError(RuntimeError):
    """Raised when the live provider returns a non-retryable error."""


class Transport(Protocol):
    def post(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout: float,
    ) -> tuple[int, str]: ...


class UrllibTransport:
    """Default HTTP transport using urllib.request."""

    def post(
        self,
        url: str,
        headers: dict[str, str],
        payload: dict[str, Any],
        timeout: float,
    ) -> tuple[int, str]:
        request = urllib.request.Request(
            url,
            data=json.dumps(payload).encode("utf-8"),
            headers=headers,
            method="POST",
        )
        try:
            with urllib.request.urlopen(request, timeout=timeout) as response:
                return int(response.status), response.read().decode("utf-8", "replace")
        except urllib.error.HTTPError as exc:
            body = exc.read().decode("utf-8", "replace") if exc.fp else str(exc)
            return int(exc.code), body
        except (urllib.error.URLError, TimeoutError, OSError) as exc:
            return 0, str(exc)


@dataclass
class LiveConfig:
    api_key: str
    model: str = "gemini-2.5-flash"
    base_url: str = DEFAULT_BASE_URL
    temperature: float = 0.0
    timeout: float = 90.0
    max_retries: int = 4

    @classmethod
    def from_env(cls) -> LiveConfig:
        api_key = os.environ.get("LLM_API_KEY", "").strip()
        if not api_key:
            raise BackendConfigError(
                "LLM_API_KEY is not set. Export LLM_API_KEY (and optionally LLM_MODEL, "
                "LLM_BASE_URL, LLM_TEMPERATURE) to run --target live."
            )
        model = os.environ.get("LLM_MODEL", "gemini-2.5-flash").strip() or "gemini-2.5-flash"
        base_url = os.environ.get("LLM_BASE_URL", DEFAULT_BASE_URL).strip() or DEFAULT_BASE_URL
        if not base_url.endswith("/"):
            base_url += "/"
        try:
            temperature = float(os.environ.get("LLM_TEMPERATURE", "0"))
        except ValueError:
            temperature = 0.0
        return cls(api_key=api_key, model=model, base_url=base_url, temperature=temperature)


class LiveBackend:
    """Chat-completions client with tool calling, usage accounting, and retries."""

    def __init__(
        self,
        config: LiveConfig,
        *,
        transport: Transport | None = None,
        sleeper: Callable[[float], None] = time.sleep,
    ) -> None:
        self.config = config
        self.name = f"live:{config.model}"
        self.transport = transport or UrllibTransport()
        self.sleeper = sleeper
        self.endpoint = config.base_url.rstrip("/") + "/chat/completions"

    def generate(
        self,
        system: str,
        messages: list[dict[str, Any]],
        tools: list[ToolSpec],
    ) -> AssistantTurn:
        payload: dict[str, Any] = {
            "model": self.config.model,
            "temperature": self.config.temperature,
            "messages": [{"role": "system", "content": system}, *messages],
        }
        if tools:
            payload["tools"] = [spec.to_openai() for spec in tools]
            payload["tool_choice"] = "auto"
        headers = {
            "Authorization": f"Bearer {self.config.api_key}",
            "Content-Type": "application/json",
        }

        last_status = 0
        last_body = ""
        for attempt in range(self.config.max_retries + 1):
            status, body = self.transport.post(self.endpoint, headers, payload, self.config.timeout)
            if status == 200:
                return self._parse(body)
            last_status, last_body = status, body
            if status in RETRYABLE_STATUS and attempt < self.config.max_retries:
                delay = min(2.0 ** (attempt + 1), 30.0)
                if status == 429:
                    delay = max(delay, 5.0)
                self.sleeper(delay)
                continue
            break
        raise BackendError(f"live backend HTTP {last_status}: {last_body[:400]}")

    def _parse(self, body: str) -> AssistantTurn:
        try:
            data = json.loads(body)
        except json.JSONDecodeError as exc:
            raise BackendError(f"live backend returned non-JSON: {body[:200]}") from exc
        try:
            message = data["choices"][0]["message"]
        except (KeyError, IndexError, TypeError) as exc:
            raise BackendError(f"unexpected completion payload: {body[:300]}") from exc

        content = message.get("content")
        if isinstance(content, list):
            parts = [
                part.get("text", "")
                for part in content
                if isinstance(part, dict) and part.get("type") in (None, "text", "output_text")
            ]
            content = "".join(str(part) for part in parts)
        text = content if isinstance(content, str) and content != "" else None

        tool_calls: list[ToolCall] = []
        for index, raw in enumerate(message.get("tool_calls") or []):
            function = raw.get("function") or {}
            name = str(function.get("name") or "")
            raw_args = function.get("arguments")
            arguments: dict[str, Any]
            if isinstance(raw_args, dict):
                arguments = raw_args
            elif isinstance(raw_args, str) and raw_args.strip():
                try:
                    parsed = json.loads(raw_args)
                except json.JSONDecodeError:
                    parsed = {"_raw": raw_args}
                arguments = parsed if isinstance(parsed, dict) else {"_raw": parsed}
            else:
                arguments = {}
            tool_calls.append(
                ToolCall(
                    id=str(raw.get("id") or f"call_{index}"),
                    name=name,
                    arguments=arguments,
                    extra_content=raw.get("extra_content"),
                )
            )

        usage_raw = data.get("usage") or {}
        usage: dict[str, int] = {}
        for key in ("prompt_tokens", "completion_tokens", "total_tokens"):
            value = usage_raw.get(key)
            if isinstance(value, (int, float)):
                usage[key] = int(value)
        return AssistantTurn(text=text, tool_calls=tool_calls, usage=usage)
