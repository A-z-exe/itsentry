"""HTTP client for talking to the Sentinel Manager API.

The agent authenticates with the shared API key (``SENTINEL_AGENT_API_KEY``) to
obtain a short-lived, host-bound JWT and caches it until shortly before expiry.
All transport errors are wrapped in :class:`ApiError` so callers can apply
their own retry/backoff policy.
"""

from __future__ import annotations

import logging
import threading
import time
from collections.abc import Callable
from typing import Any
from urllib.parse import quote

import httpx

from sentinel_agent import __version__
from sentinel_agent.config import AgentConfig

logger = logging.getLogger(__name__)

MAX_EVENTS_PER_BATCH = 100


class ApiError(Exception):
    """Raised when a Manager API call fails (network, auth or HTTP error)."""

    def __init__(self, message: str, status_code: int | None = None) -> None:
        super().__init__(message)
        self.status_code = status_code


class ApiClient:
    """Thread-safe API client with cached agent JWT and optional mTLS."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        client: httpx.Client | None = None,
        monotonic: Callable[[], float] = time.monotonic,
        wall_clock: Callable[[], float] = time.time,
    ) -> None:
        self.config = config
        self._client = client
        self._owns_client = client is None
        self._monotonic = monotonic
        self._wall_clock = wall_clock
        self._lock = threading.Lock()
        self._token: str | None = None
        self._token_expiry: float = 0.0

    # ------------------------------------------------------------------ transport
    def _verify_option(self) -> bool | str:
        if not self.config.verify_tls:
            return False
        return self.config.ca_cert or True

    def _cert_option(self) -> tuple[str, str] | None:
        if self.config.client_cert and self.config.client_key:
            return (self.config.client_cert, self.config.client_key)
        return None

    def _http(self) -> httpx.Client:
        if self._client is None:
            kwargs: dict[str, Any] = {
                "timeout": self.config.request_timeout_sec,
                "verify": self._verify_option(),
                "headers": {"User-Agent": f"sentinel-agent/{__version__}"},
            }
            cert = self._cert_option()
            if cert is not None:
                kwargs["cert"] = cert
            self._client = httpx.Client(**kwargs)
        return self._client

    def close(self) -> None:
        """Close the underlying HTTP client when owned by this instance."""
        if self._client is not None and self._owns_client:
            self._client.close()
        self._client = None

    # ------------------------------------------------------------------ auth
    def _invalidate_token(self) -> None:
        self._token = None
        self._token_expiry = 0.0

    def _fetch_token(self) -> str:
        url = f"{self.config.manager_url}/api/v1/agents/token"
        body = {"host_id": self.config.host_id, "api_key": self.config.api_key}
        try:
            response = self._http().post(url, json=body)
        except httpx.HTTPError as exc:
            raise ApiError(f"Token request failed: {type(exc).__name__}") from exc
        if response.status_code != 200:
            raise ApiError(
                f"Token request rejected with HTTP {response.status_code}",
                status_code=response.status_code,
            )
        try:
            data = response.json()
            token = str(data["access_token"])
            expires_in = float(data.get("expires_in", 3600))
        except (ValueError, KeyError, TypeError) as exc:
            raise ApiError("Malformed token response") from exc
        margin = min(float(self.config.token_refresh_margin_sec), max(0.0, expires_in / 2))
        self._token = token
        self._token_expiry = self._monotonic() + max(0.0, expires_in - margin)
        logger.info("Acquired agent token", extra={"extra_fields": {"expires_in": expires_in}})
        return token

    def _get_token(self, *, force_refresh: bool = False) -> str:
        with self._lock:
            if force_refresh or self._token is None or self._monotonic() >= self._token_expiry:
                self._invalidate_token()
                return self._fetch_token()
            return self._token

    def _request(
        self, method: str, path: str, body: dict[str, Any] | None = None
    ) -> dict[str, Any]:
        url = f"{self.config.manager_url}{path}"
        last_error: ApiError | None = None
        for attempt in range(2):
            token = self._get_token(force_refresh=attempt > 0)
            headers = {"Authorization": f"Bearer {token}"}
            try:
                if method == "GET":
                    response = self._http().get(url, headers=headers)
                else:
                    response = self._http().request(method, url, json=body, headers=headers)
            except httpx.HTTPError as exc:
                raise ApiError(f"Request to {path} failed: {type(exc).__name__}") from exc
            if response.status_code == 401 and attempt == 0:
                last_error = ApiError("Agent token rejected", status_code=401)
                with self._lock:
                    self._invalidate_token()
                continue
            if response.status_code >= 400:
                detail = ""
                try:
                    payload = response.json()
                    if isinstance(payload, dict):
                        detail = str(payload.get("detail", ""))
                except ValueError:
                    detail = response.text[:200]
                raise ApiError(
                    f"HTTP {response.status_code} from {path}: {detail}",
                    status_code=response.status_code,
                )
            try:
                data = response.json()
            except ValueError as exc:
                raise ApiError(f"Malformed JSON from {path}") from exc
            if not isinstance(data, dict):
                raise ApiError(f"Unexpected JSON from {path}")
            return data
        raise last_error or ApiError("Authentication failed", status_code=401)

    def _post(self, path: str, body: dict[str, Any]) -> dict[str, Any]:
        return self._request("POST", path, body)

    def _get(self, path: str) -> dict[str, Any]:
        return self._request("GET", path)

    # ------------------------------------------------------------------ endpoints
    def heartbeat(self, payload: dict[str, Any] | None = None) -> dict[str, Any]:
        """Send a heartbeat and return the server response."""
        body = dict(payload or {})
        body["host_id"] = self.config.host_id
        return self._post("/api/v1/agents/heartbeat", body)

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        """Send a batch of events (1..100) for this host."""
        if not events:
            raise ValueError("events must not be empty")
        if len(events) > MAX_EVENTS_PER_BATCH:
            raise ValueError(f"at most {MAX_EVENTS_PER_BATCH} events per batch")
        body = {"host_id": self.config.host_id, "events": events}
        return self._post("/api/v1/agents/events", body)

    def _host_path(self, suffix: str) -> str:
        host = quote(self.config.host_id, safe="")
        return f"/api/v1/agents/{host}{suffix}"

    def get_pending_actions(self) -> list[dict[str, Any]]:
        """Fetch actions queued for this host (Manager marks them delivered)."""
        data = self._get(self._host_path("/actions/pending"))
        actions = data.get("actions")
        if not isinstance(actions, list) or not all(
            isinstance(item, dict) and isinstance(item.get("id"), str) and item["id"]
            for item in actions
        ):
            raise ApiError("Malformed pending actions response")
        return actions

    def report_action_result(
        self,
        action_id: str,
        *,
        status: str,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        """Report the terminal status of one remote action."""
        if status not in {"completed", "failed"}:
            raise ValueError("status must be 'completed' or 'failed'")
        if not action_id:
            raise ValueError("action_id must not be empty")
        body: dict[str, Any] = {"status": status, "result": result or {}}
        if error:
            body["error"] = error[:2000]
        path = self._host_path(f"/actions/{quote(action_id, safe='')}/result")
        return self._post(path, body)
