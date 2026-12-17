"""Synchronous LLM client for OpenAI-compatible and Ollama chat endpoints.

The client is intentionally small and dependency-free beyond ``httpx``: it sends
a list of chat messages and returns the assistant reply as plain text. Every
failure (network error, HTTP error, malformed response) is raised as
:class:`LLMError` with a message that never contains credentials.
"""

from __future__ import annotations

import logging
from typing import Any

import httpx

from app.core.config import Settings, get_settings

logger = logging.getLogger(__name__)

SUPPORTED_PROVIDERS = ("openai", "ollama")

Message = dict[str, str]


class LLMError(RuntimeError):
    """Raised when the LLM provider is disabled, unreachable or returns bad data."""


def _content_from_openai(data: Any) -> str | None:
    """Extract ``choices[0].message.content`` from an OpenAI chat completion."""
    try:
        content = data["choices"][0]["message"]["content"]
    except (KeyError, IndexError, TypeError):
        return None
    return content if isinstance(content, str) else None


def _content_from_ollama(data: Any) -> str | None:
    """Extract ``message.content`` from an Ollama chat response."""
    try:
        content = data["message"]["content"]
    except (KeyError, TypeError):
        return None
    return content if isinstance(content, str) else None


class LLMClient:
    """Chat client bound to the configured provider (``openai`` or ``ollama``)."""

    def __init__(
        self,
        settings: Settings | None = None,
        *,
        transport: httpx.BaseTransport | None = None,
        client: httpx.Client | None = None,
    ) -> None:
        self._settings = settings or get_settings()
        self._transport = transport
        self._client = client

    # ------------------------------------------------------------------ config
    @property
    def provider(self) -> str:
        """Normalised provider name from settings (may be ``disabled``)."""
        return self._settings.ai_provider_name

    @property
    def enabled(self) -> bool:
        """True when a supported provider is configured."""
        return self.provider in SUPPORTED_PROVIDERS

    @property
    def model(self) -> str:
        """Model name for the active provider (empty when disabled)."""
        if self.provider == "openai":
            return self._settings.openai_model
        if self.provider == "ollama":
            return self._settings.ollama_model
        return ""

    @property
    def base_url(self) -> str:
        """Base URL of the active provider (empty when disabled)."""
        if self.provider == "openai":
            return self._settings.openai_base_url.rstrip("/")
        if self.provider == "ollama":
            return self._settings.ollama_base_url.rstrip("/")
        return ""

    def status(self) -> dict[str, Any]:
        """Safe, non-secret status summary for the API (never exposes API keys)."""
        return {
            "provider": self.provider if self.enabled else "disabled",
            "enabled": self.enabled,
            "model": self.model or None,
            "base_url": self.base_url or None,
            "api_key_configured": bool(self._settings.openai_api_key),
        }

    # ------------------------------------------------------------------ transport
    def _request(
        self,
        method: str,
        url: str,
        *,
        headers: dict[str, str] | None = None,
        json_body: dict[str, Any] | None = None,
    ) -> httpx.Response:
        if self._client is not None:
            return self._client.request(method, url, headers=headers, json=json_body)
        timeout = httpx.Timeout(self._settings.ai_timeout_sec)
        if self._transport is not None:
            with httpx.Client(transport=self._transport, timeout=timeout) as client:
                return client.request(method, url, headers=headers, json=json_body)
        with httpx.Client(timeout=timeout) as client:
            return client.request(method, url, headers=headers, json=json_body)

    # ------------------------------------------------------------------ chat
    def chat(
        self,
        messages: list[Message],
        *,
        max_tokens: int | None = None,
        temperature: float | None = None,
    ) -> str:
        """Send chat messages and return the assistant reply text."""
        if not self.enabled:
            raise LLMError("AI provider is disabled")
        provider = self.provider
        if provider == "openai":
            content = self._chat_openai(messages, max_tokens=max_tokens, temperature=temperature)
        else:
            content = self._chat_ollama(messages, max_tokens=max_tokens, temperature=temperature)
        reply = (content or "").strip()
        if not reply:
            raise LLMError(f"{provider} returned an empty response")
        return reply

    def _chat_openai(
        self,
        messages: list[Message],
        *,
        max_tokens: int | None,
        temperature: float | None,
    ) -> str:
        url = f"{self.base_url}/chat/completions"
        headers = {"Content-Type": "application/json"}
        if self._settings.openai_api_key:
            headers["Authorization"] = f"Bearer {self._settings.openai_api_key}"
        body: dict[str, Any] = {
            "model": self._settings.openai_model,
            "messages": messages,
            "max_tokens": max_tokens or self._settings.ai_max_tokens,
            "temperature": (self._settings.ai_temperature if temperature is None else temperature),
        }
        data = self._post_json("openai", url, headers=headers, body=body)
        return self._parse("openai", data, _content_from_openai)

    def _chat_ollama(
        self,
        messages: list[Message],
        *,
        max_tokens: int | None,
        temperature: float | None,
    ) -> str:
        url = f"{self.base_url}/api/chat"
        body: dict[str, Any] = {
            "model": self._settings.ollama_model,
            "messages": messages,
            "stream": False,
            "options": {
                "num_predict": max_tokens or self._settings.ai_max_tokens,
                "temperature": (
                    self._settings.ai_temperature if temperature is None else temperature
                ),
            },
        }
        data = self._post_json("ollama", url, headers=None, body=body)
        return self._parse("ollama", data, _content_from_ollama)

    def _post_json(
        self,
        provider: str,
        url: str,
        *,
        headers: dict[str, str] | None,
        body: dict[str, Any],
    ) -> Any:
        try:
            response = self._request("POST", url, headers=headers, json_body=body)
        except httpx.HTTPError as exc:
            logger.warning(
                "LLM request failed",
                extra={"extra_fields": {"provider": provider, "error": type(exc).__name__}},
            )
            raise LLMError(f"{provider} is unreachable ({type(exc).__name__})") from exc
        if response.status_code < 200 or response.status_code >= 300:
            logger.warning(
                "LLM provider returned an error status",
                extra={"extra_fields": {"provider": provider, "status_code": response.status_code}},
            )
            raise LLMError(f"{provider} returned HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError as exc:
            raise LLMError(f"{provider} returned invalid JSON") from exc

    @staticmethod
    def _parse(provider: str, data: Any, extractor: Any) -> str:
        content = extractor(data)
        if content is None:
            raise LLMError(f"{provider} returned an unexpected response shape")
        return content


def build_llm_client(settings: Settings | None = None) -> LLMClient:
    """Create an :class:`LLMClient` from application settings."""
    return LLMClient(settings or get_settings())


__all__ = ["LLMClient", "LLMError", "Message", "SUPPORTED_PROVIDERS", "build_llm_client"]
