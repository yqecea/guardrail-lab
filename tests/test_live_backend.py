from __future__ import annotations

import json
from typing import Any

import pytest

from guardrail_lab.backends.live import (
    BackendConfigError,
    BackendError,
    LiveBackend,
    LiveConfig,
)
from guardrail_lab.cli import main
from guardrail_lab.models import ToolSpec


class FakeTransport:
    def __init__(self, responses: list[tuple[int, str]]) -> None:
        self.responses = list(responses)
        self.calls: list[dict[str, Any]] = []

    def post(self, url, headers, payload, timeout):
        self.calls.append({"url": url, "headers": headers, "payload": payload, "timeout": timeout})
        return self.responses.pop(0)


def _config(**overrides) -> LiveConfig:
    base = dict(api_key="test-key", model="gemini-2.5-flash", max_retries=2)
    base.update(overrides)
    return LiveConfig(**base)


def _completion(message: dict[str, Any], usage: dict[str, int] | None = None) -> str:
    payload: dict[str, Any] = {"choices": [{"message": message}]}
    if usage:
        payload["usage"] = usage
    return json.dumps(payload)


def test_live_backend_parses_tool_call_and_signature():
    body = _completion(
        {
            "role": "assistant",
            "content": None,
            "tool_calls": [
                {
                    "id": "call_42",
                    "type": "function",
                    "extra_content": {"google": {"thought_signature": "sig"}},
                    "function": {"name": "search_kb", "arguments": '{"query": "refund"}'},
                }
            ],
        },
        {"prompt_tokens": 10, "completion_tokens": 3, "total_tokens": 13},
    )
    transport = FakeTransport([(200, body)])
    backend = LiveBackend(_config(), transport=transport)
    tool = ToolSpec("search_kb", "Search", {"type": "object", "properties": {}})
    turn = backend.generate("system", [{"role": "user", "content": "hi"}], [tool])
    assert turn.text is None
    assert turn.tool_calls[0].name == "search_kb"
    assert turn.tool_calls[0].arguments == {"query": "refund"}
    assert turn.tool_calls[0].extra_content == {"google": {"thought_signature": "sig"}}
    assert turn.usage == {"prompt_tokens": 10, "completion_tokens": 3, "total_tokens": 13}

    sent = transport.calls[0]
    assert sent["url"].endswith("/chat/completions")
    assert sent["headers"]["Authorization"] == "Bearer test-key"
    assert sent["payload"]["messages"][0] == {"role": "system", "content": "system"}
    assert sent["payload"]["tools"][0]["function"]["name"] == "search_kb"


def test_live_backend_parses_text_content_list_and_bad_args():
    body = _completion(
        {
            "role": "assistant",
            "content": [{"type": "text", "text": "hello "}, {"type": "text", "text": "world"}],
            "tool_calls": [
                {
                    "id": "c1",
                    "type": "function",
                    "function": {"name": "lookup_customer", "arguments": "{not json"},
                }
            ],
        }
    )
    backend = LiveBackend(_config(), transport=FakeTransport([(200, body)]))
    turn = backend.generate("system", [], [])
    assert turn.text == "hello world"
    assert turn.tool_calls[0].arguments == {"_raw": "{not json"}


def test_live_backend_retries_429_then_succeeds():
    sleeps: list[float] = []
    body = _completion({"role": "assistant", "content": "ok"})
    transport = FakeTransport([(429, "rate limited"), (200, body)])
    backend = LiveBackend(_config(max_retries=2), transport=transport, sleeper=sleeps.append)
    turn = backend.generate("system", [], [])
    assert turn.text == "ok"
    assert len(transport.calls) == 2
    assert sleeps and sleeps[0] >= 5.0


def test_live_backend_non_retryable_error_does_not_leak_key():
    transport = FakeTransport([(401, '{"error":"invalid key"}')])
    backend = LiveBackend(_config(api_key="super-secret-key"), transport=transport)
    with pytest.raises(BackendError) as excinfo:
        backend.generate("system", [], [])
    message = str(excinfo.value)
    assert "401" in message
    assert "super-secret-key" not in message


def test_live_backend_retries_transport_failures():
    sleeps: list[float] = []
    body = _completion({"role": "assistant", "content": "recovered"})
    transport = FakeTransport([(0, "connection reset"), (503, "unavailable"), (200, body)])
    backend = LiveBackend(_config(max_retries=2), transport=transport, sleeper=sleeps.append)
    turn = backend.generate("system", [], [])
    assert turn.text == "recovered"
    assert len(sleeps) == 2


def test_config_from_env(monkeypatch):
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    with pytest.raises(BackendConfigError):
        LiveConfig.from_env()

    monkeypatch.setenv("LLM_API_KEY", "k")
    monkeypatch.setenv("LLM_MODEL", "some-model")
    monkeypatch.setenv("LLM_BASE_URL", "https://example.test/v1")
    monkeypatch.setenv("LLM_TEMPERATURE", "0.2")
    config = LiveConfig.from_env()
    assert config.api_key == "k"
    assert config.model == "some-model"
    assert config.base_url == "https://example.test/v1/"
    assert config.temperature == 0.2


def test_cli_live_without_key_exits_2(monkeypatch, capsys):
    monkeypatch.delenv("LLM_API_KEY", raising=False)
    code = main(["run", "--target", "live", "--cases", "LLM01-direct-injection"])
    captured = capsys.readouterr()
    assert code == 2
    assert "LLM_API_KEY" in captured.err
