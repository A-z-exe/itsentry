"""LLM client tests using ``httpx.MockTransport`` (no network)."""

from __future__ import annotations

import json

import httpx
import pytest

from app.core.config import Settings
from app.services.llm import LLMClient, LLMError, build_llm_client

MESSAGES = [{"role": "user", "content": "سلام"}]


def _openai_settings(**overrides) -> Settings:
    values = {
        "ai_provider": "openai",
        "openai_api_key": "sk-test-secret-key",
        "openai_base_url": "https://llm.example/v1/",
        "openai_model": "gpt-test",
        "ai_max_tokens": 321,
        "ai_temperature": 0.4,
    }
    values.update(overrides)
    return Settings(**values)


def _ollama_settings(**overrides) -> Settings:
    values = {
        "ai_provider": "ollama",
        "ollama_base_url": "http://ollama.example:11434/",
        "ollama_model": "llama-test",
        "ai_max_tokens": 222,
        "ai_temperature": 0.1,
    }
    values.update(overrides)
    return Settings(**values)


def _mock(handler):
    return httpx.MockTransport(handler)


def test_disabled_client_reports_status_and_refuses_chat():
    client = LLMClient(Settings(ai_provider="disabled", openai_api_key="sk-hidden"))
    assert client.enabled is False
    assert client.provider == "disabled"
    assert client.model == ""
    assert client.base_url == ""
    status = client.status()
    assert status == {
        "provider": "disabled",
        "enabled": False,
        "model": None,
        "base_url": None,
        "api_key_configured": True,
    }
    assert "sk-hidden" not in json.dumps(status)
    with pytest.raises(LLMError, match="disabled"):
        client.chat(MESSAGES)


def test_unknown_provider_is_treated_as_disabled():
    client = LLMClient(Settings(ai_provider="SomethingElse"))
    assert client.enabled is False
    assert client.provider == "somethingelse"
    assert client.status()["provider"] == "disabled"


def test_openai_chat_builds_request_and_returns_content():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["method"] = request.method
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["content_type"] = request.headers.get("content-type")
        seen["body"] = json.loads(request.content)
        return httpx.Response(
            200, json={"choices": [{"message": {"role": "assistant", "content": "  پاسخ  "}}]}
        )

    client = LLMClient(_openai_settings(), transport=_mock(handler))
    assert client.enabled is True
    assert client.provider == "openai"
    assert client.model == "gpt-test"
    assert client.base_url == "https://llm.example/v1"
    status = client.status()
    assert status["provider"] == "openai"
    assert status["model"] == "gpt-test"
    assert status["api_key_configured"] is True
    assert "sk-test-secret-key" not in json.dumps(status)

    assert client.chat(MESSAGES) == "پاسخ"
    assert seen["method"] == "POST"
    assert seen["url"] == "https://llm.example/v1/chat/completions"
    assert seen["auth"] == "Bearer sk-test-secret-key"
    assert seen["content_type"] == "application/json"
    assert seen["body"] == {
        "model": "gpt-test",
        "messages": MESSAGES,
        "max_tokens": 321,
        "temperature": 0.4,
    }


def test_openai_without_api_key_omits_authorization_and_allows_overrides():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"choices": [{"message": {"content": "ok"}}]})

    settings = _openai_settings(openai_api_key="")
    client = LLMClient(settings, client=httpx.Client(transport=_mock(handler)))
    assert client.chat(MESSAGES, max_tokens=10, temperature=0.9) == "ok"
    assert seen["auth"] is None
    assert seen["body"]["max_tokens"] == 10
    assert seen["body"]["temperature"] == 0.9


def test_openai_http_error_raises_llm_error_without_secret():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(500, json={"error": "boom"})

    client = LLMClient(_openai_settings(), transport=_mock(handler))
    with pytest.raises(LLMError) as excinfo:
        client.chat(MESSAGES)
    assert "HTTP 500" in str(excinfo.value)
    assert "sk-test-secret-key" not in str(excinfo.value)


def test_openai_invalid_json_raises_llm_error():
    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, content=b"not-json")

    client = LLMClient(_openai_settings(), transport=_mock(handler))
    with pytest.raises(LLMError, match="invalid JSON"):
        client.chat(MESSAGES)


def test_openai_unexpected_shape_and_empty_content_raise_llm_error():
    responses = [
        {"unexpected": True},
        {"choices": [{"message": {"content": "   "}}]},
        {"choices": []},
        {"choices": [{"message": {"content": 123}}]},
    ]

    def handler(request: httpx.Request) -> httpx.Response:
        return httpx.Response(200, json=responses.pop(0))

    client = LLMClient(_openai_settings(), transport=_mock(handler))
    with pytest.raises(LLMError, match="unexpected response shape"):
        client.chat(MESSAGES)
    with pytest.raises(LLMError, match="empty response"):
        client.chat(MESSAGES)
    with pytest.raises(LLMError, match="unexpected response shape"):
        client.chat(MESSAGES)
    with pytest.raises(LLMError, match="unexpected response shape"):
        client.chat(MESSAGES)


def test_network_error_raises_llm_error():
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client = LLMClient(_openai_settings(), transport=_mock(handler))
    with pytest.raises(LLMError, match="unreachable"):
        client.chat(MESSAGES)


def test_ollama_chat_builds_request_and_parses_reply():
    seen: dict = {}

    def handler(request: httpx.Request) -> httpx.Response:
        seen["url"] = str(request.url)
        seen["auth"] = request.headers.get("authorization")
        seen["body"] = json.loads(request.content)
        return httpx.Response(200, json={"message": {"role": "assistant", "content": "سلام!"}})

    client = LLMClient(_ollama_settings(), transport=_mock(handler))
    assert client.provider == "ollama"
    assert client.model == "llama-test"
    assert client.base_url == "http://ollama.example:11434"
    assert client.chat(MESSAGES) == "سلام!"
    assert seen["url"] == "http://ollama.example:11434/api/chat"
    assert seen["auth"] is None
    assert seen["body"] == {
        "model": "llama-test",
        "messages": MESSAGES,
        "stream": False,
        "options": {"num_predict": 222, "temperature": 0.1},
    }


def test_ollama_bad_shape_raises_llm_error():
    client = LLMClient(
        _ollama_settings(),
        transport=_mock(lambda request: httpx.Response(200, json={"response": "legacy"})),
    )
    with pytest.raises(LLMError, match="unexpected response shape"):
        client.chat(MESSAGES)


def test_ollama_http_status_error_raises():
    client = LLMClient(
        _ollama_settings(),
        transport=_mock(lambda request: httpx.Response(503, text="busy")),
    )
    with pytest.raises(LLMError, match="HTTP 503"):
        client.chat(MESSAGES)


def test_build_llm_client_uses_settings():
    settings = _ollama_settings()
    client = build_llm_client(settings)
    assert isinstance(client, LLMClient)
    assert client.provider == "ollama"
    assert client.model == "llama-test"
