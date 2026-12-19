"""Tests for sentinel_agent.utils.api_client."""

from __future__ import annotations

import json
from typing import Any

import httpx
import pytest

from sentinel_agent.config import AgentConfig
from sentinel_agent.utils import api_client as api_module
from sentinel_agent.utils.api_client import ApiClient, ApiError


class Clock:
    def __init__(self) -> None:
        self.now = 1000.0

    def __call__(self) -> float:
        return self.now


def make_config(**overrides: Any) -> AgentConfig:
    base: dict[str, Any] = {
        "manager_url": "http://mgr.test",
        "api_key": "secret",
        "host_id": "PC-1",
        "request_timeout_sec": 5.0,
    }
    base.update(overrides)
    return AgentConfig(**base)


def make_client(handler, clock: Clock | None = None, **config_overrides: Any) -> ApiClient:
    clock = clock or Clock()
    http = httpx.Client(transport=httpx.MockTransport(handler))
    return ApiClient(
        make_config(**config_overrides), client=http, monotonic=clock, wall_clock=clock
    )


def json_response(payload: Any, status_code: int = 200) -> httpx.Response:
    return httpx.Response(status_code, json=payload)


def test_token_is_cached_and_reused() -> None:
    calls: list[tuple[str, str]] = []
    seen_bodies: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        calls.append((request.method, request.url.path))
        if request.url.path == "/api/v1/agents/token":
            seen_bodies.append(json.loads(request.content))
            return json_response({"access_token": "tok-1", "expires_in": 3600})
        assert request.headers["Authorization"] == "Bearer tok-1"
        return json_response({"ok": True, "host_id": "PC-1", "next_heartbeat_sec": 30})

    client = make_client(handler)
    client.heartbeat({"machine": "pc"})
    client.heartbeat()
    assert [path for _, path in calls] == [
        "/api/v1/agents/token",
        "/api/v1/agents/heartbeat",
        "/api/v1/agents/heartbeat",
    ]
    assert seen_bodies[0] == {"host_id": "PC-1", "api_key": "secret"}


def test_token_expires_and_is_refreshed() -> None:
    clock = Clock()
    tokens = iter(["tok-1", "tok-2"])

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": next(tokens), "expires_in": 100})
        return json_response({"ok": True})

    client = make_client(handler, clock, token_refresh_margin_sec=30)
    client.heartbeat()
    clock.now += 69
    client.heartbeat()
    clock.now += 2  # 71s > 100 - 30
    client.heartbeat()


def test_margin_never_exceeds_half_the_token_lifetime() -> None:
    clock = Clock()
    issued = 0

    def handler(request: httpx.Request) -> httpx.Response:
        nonlocal issued
        if request.url.path.endswith("/token"):
            issued += 1
            return json_response({"access_token": f"tok-{issued}", "expires_in": 100})
        return json_response({"ok": True})

    client = make_client(handler, clock, token_refresh_margin_sec=1000)
    client.heartbeat()
    clock.now += 49
    client.heartbeat()
    assert issued == 1
    clock.now += 2
    client.heartbeat()
    assert issued == 2


def test_401_forces_token_refresh_and_retries_once() -> None:
    clock = Clock()
    tokens = iter(["stale", "fresh"])
    attempts = {"events": 0}

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": next(tokens), "expires_in": 3600})
        attempts["events"] += 1
        if request.headers["Authorization"] == "Bearer stale":
            return json_response({"detail": "expired"}, status_code=401)
        assert request.headers["Authorization"] == "Bearer fresh"
        return json_response({"accepted": 1, "alerts_created": []})

    client = make_client(handler, clock)
    result = client.send_events([{"ts": "2026-01-01T00:00:00Z", "type": "a.b", "payload": {}}])
    assert result["accepted"] == 1
    assert attempts["events"] == 2


def test_repeated_401_raises_api_error() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": "tok", "expires_in": 3600})
        return json_response({"detail": "nope"}, status_code=401)

    client = make_client(handler)
    with pytest.raises(ApiError) as excinfo:
        client.heartbeat()
    assert excinfo.value.status_code == 401


def test_404_is_surfaced_with_status() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": "tok", "expires_in": 3600})
        return json_response({"detail": "unknown agent"}, status_code=404)

    client = make_client(handler)
    with pytest.raises(ApiError) as excinfo:
        client.send_events([{"type": "a.b", "payload": {}}])
    assert excinfo.value.status_code == 404
    assert "unknown agent" in str(excinfo.value)


@pytest.mark.parametrize(
    "response",
    [
        httpx.Response(401, json={"detail": "bad key"}),
        httpx.Response(500, json={"detail": "server down"}),
        httpx.Response(502, text="bad gateway"),
        httpx.Response(200, json={"expires_in": 3600}),
        httpx.Response(200, json={"access_token": "t", "expires_in": "soon"}),
        httpx.Response(200, text="not json"),
    ],
)
def test_token_request_failures(response: httpx.Response) -> None:
    client = make_client(lambda request: response)
    with pytest.raises(ApiError):
        client.heartbeat()


def test_token_transport_error_is_wrapped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        raise httpx.ConnectError("refused", request=request)

    client = make_client(handler)
    with pytest.raises(ApiError, match="Token request failed"):
        client.heartbeat()


def test_event_transport_error_is_wrapped() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": "tok", "expires_in": 3600})
        raise httpx.ReadTimeout("slow", request=request)

    client = make_client(handler)
    with pytest.raises(ApiError, match="failed"):
        client.heartbeat()


@pytest.mark.parametrize(
    "response, expected_fragment",
    [
        (httpx.Response(500, json={"detail": "kaput"}), "kaput"),
        (httpx.Response(503, text="maintenance"), "maintenance"),
        (httpx.Response(200, text="oops"), "Malformed JSON"),
        (httpx.Response(200, json=[1, 2, 3]), "Unexpected JSON"),
    ],
)
def test_post_error_shapes(response: httpx.Response, expected_fragment: str) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": "tok", "expires_in": 3600})
        return response

    client = make_client(handler)
    with pytest.raises(ApiError, match=expected_fragment):
        client.heartbeat()


def test_error_response_with_non_dict_json_uses_text() -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": "tok", "expires_in": 3600})
        return httpx.Response(400, text="plain failure")

    client = make_client(handler)
    with pytest.raises(ApiError) as excinfo:
        client.heartbeat()
    assert excinfo.value.status_code == 400
    assert "plain failure" in str(excinfo.value)


def test_send_events_validates_batch_size() -> None:
    client = ApiClient(make_config())
    with pytest.raises(ValueError):
        client.send_events([])
    with pytest.raises(ValueError):
        client.send_events([{}] * (api_module.MAX_EVENTS_PER_BATCH + 1))
    # No request was attempted, so no token fetch / network happened.
    assert client._client is None


def test_heartbeat_always_sets_host_id() -> None:
    captured: list[dict[str, Any]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": "tok", "expires_in": 3600})
        captured.append(json.loads(request.content))
        return json_response({"ok": True})

    client = make_client(handler)
    client.heartbeat({"host_id": "EVIL", "machine": "m"})
    assert captured[0]["host_id"] == "PC-1"
    assert captured[0]["machine"] == "m"


def test_transport_options_for_owned_client(monkeypatch: pytest.MonkeyPatch) -> None:
    captured: list[dict[str, Any]] = []
    closed: list[bool] = []

    class FakeClient:
        def __init__(self, **kwargs: Any) -> None:
            captured.append(kwargs)

        def close(self) -> None:
            closed.append(True)

    monkeypatch.setattr(api_module.httpx, "Client", FakeClient)
    config = make_config(
        verify_tls=True,
        ca_cert="C:/certs/ca.pem",
        client_cert="C:/certs/agent.crt",
        client_key="C:/certs/agent.key",
    )
    client = ApiClient(config)
    http = client._http()
    assert client._http() is http
    assert captured[0]["verify"] == "C:/certs/ca.pem"
    assert captured[0]["cert"] == ("C:/certs/agent.crt", "C:/certs/agent.key")
    assert captured[0]["timeout"] == 5.0
    assert "sentinel-agent/" in captured[0]["headers"]["User-Agent"]
    client.close()
    assert closed == [True]

    captured.clear()
    insecure = ApiClient(make_config(verify_tls=False))
    insecure._http()
    assert captured[0]["verify"] is False
    assert "cert" not in captured[0]


def test_verify_option_defaults() -> None:
    assert make_client(lambda r: json_response({}))._verify_option() is True
    assert make_client(lambda r: json_response({}), verify_tls=False)._verify_option() is False
    assert make_client(lambda r: json_response({}), ca_cert="ca.pem")._verify_option() == "ca.pem"
    assert make_client(lambda r: json_response({}))._cert_option() is None
    assert (
        make_client(lambda r: json_response({}), client_cert="c.pem")._cert_option() is None
    )  # key missing


def test_close_does_not_close_injected_client() -> None:
    http = httpx.Client(transport=httpx.MockTransport(lambda r: json_response({})))
    client = ApiClient(make_config(), client=http)
    client.close()
    assert client._client is None
    assert not http.is_closed
    http.close()


def test_get_pending_actions_uses_host_scoped_get() -> None:
    seen: list[tuple[str, str]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": "tok", "expires_in": 3600})
        seen.append((request.method, request.url.path))
        return json_response(
            {
                "host_id": "PC-1",
                "actions": [{"id": "act_1", "kind": "kill_process", "params": {"pid": 5}}],
            }
        )

    client = make_client(handler)
    actions = client.get_pending_actions()
    assert [item["id"] for item in actions] == ["act_1"]
    assert seen == [("GET", "/api/v1/agents/PC-1/actions/pending")]


@pytest.mark.parametrize(
    "body",
    [{"actions": "nope"}, {"actions": ["x"]}, {"actions": [{"id": 1}]}, {}],
)
def test_get_pending_actions_rejects_malformed_responses(body: dict[str, Any]) -> None:
    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": "tok", "expires_in": 3600})
        return json_response(body)

    client = make_client(handler)
    with pytest.raises(ApiError, match="Malformed pending actions"):
        client.get_pending_actions()


def test_report_action_result_posts_body_and_truncates_error() -> None:
    captured: list[tuple[str, str, dict[str, Any]]] = []

    def handler(request: httpx.Request) -> httpx.Response:
        if request.url.path.endswith("/token"):
            return json_response({"access_token": "tok", "expires_in": 3600})
        captured.append((request.method, request.url.path, json.loads(request.content or b"{}")))
        return json_response({"id": "act_1", "status": "completed"})

    client = make_client(handler)
    client.report_action_result(
        "act_1",
        status="failed",
        result={"pid": 5},
        error="x" * 3000,
    )
    assert captured[0][0] == "POST"
    assert captured[0][1] == "/api/v1/agents/PC-1/actions/act_1/result"
    body = captured[0][2]
    assert body["status"] == "failed"
    assert body["result"] == {"pid": 5}
    assert len(body["error"]) == 2000

    client.report_action_result("act_2", status="completed")
    assert captured[1][2] == {"status": "completed", "result": {}}


@pytest.mark.parametrize(
    ("action_id", "status"),
    [("", "completed"), ("act_1", "delivered"), ("act_1", "pending")],
)
def test_report_action_result_validates_arguments(action_id: str, status: str) -> None:
    client = ApiClient(make_config())
    with pytest.raises(ValueError):
        client.report_action_result(action_id, status=status)
    assert client._client is None
