"""Tests for sentinel_agent.main: helpers, AgentApp loops and batching."""

from __future__ import annotations

import threading
import time
from collections import deque
from datetime import datetime, timedelta, timezone
from typing import Any

import pytest

from sentinel_agent import main as main_module
from sentinel_agent.config import AgentConfig
from sentinel_agent.main import AgentApp, build_heartbeat_payload, iso_utc
from sentinel_agent.utils.api_client import ApiError


def wait_for(predicate, timeout: float = 5.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.01)
    return bool(predicate())


class FakeClient:
    """Scripted stand-in for ApiClient (thread-safe)."""

    def __init__(
        self,
        heartbeat_script: list[Any] | None = None,
        send_script: list[Any] | None = None,
        pending_script: list[Any] | None = None,
    ) -> None:
        self.heartbeat_script: deque[Any] = deque(heartbeat_script or [])
        self.send_script: deque[Any] = deque(send_script or [])
        self.pending_script: deque[Any] = deque(pending_script or [])
        self.heartbeat_payloads: list[dict[str, Any]] = []
        self.send_calls: list[int] = []
        self.batches: list[list[dict[str, Any]]] = []
        self.pending_calls = 0
        self.reported: list[dict[str, Any]] = []
        self.closed = False
        self._lock = threading.Lock()

    def heartbeat(self, payload: dict[str, Any]) -> dict[str, Any]:
        with self._lock:
            self.heartbeat_payloads.append(dict(payload))
            if self.heartbeat_script:
                outcome = self.heartbeat_script.popleft()
                if isinstance(outcome, BaseException):
                    raise outcome
                if isinstance(outcome, dict):
                    return outcome
        return {"next_heartbeat_sec": 30}

    def get_pending_actions(self) -> list[dict[str, Any]]:
        with self._lock:
            self.pending_calls += 1
            if self.pending_script:
                outcome = self.pending_script.popleft()
                if isinstance(outcome, BaseException):
                    raise outcome
                return list(outcome)
        return []

    def report_action_result(
        self,
        action_id: str,
        *,
        status: str,
        result: dict[str, Any] | None = None,
        error: str | None = None,
    ) -> dict[str, Any]:
        with self._lock:
            self.reported.append(
                {
                    "action_id": action_id,
                    "status": status,
                    "result": dict(result or {}),
                    "error": error,
                }
            )
        return {"id": action_id, "status": status}

    def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
        with self._lock:
            self.send_calls.append(len(events))
            if self.send_script:
                outcome = self.send_script.popleft()
                if isinstance(outcome, BaseException):
                    raise outcome
            self.batches.append([dict(event) for event in events])
        return {"accepted": len(events), "alerts_created": []}

    def close(self) -> None:
        self.closed = True

    def delivered_types(self) -> list[str]:
        with self._lock:
            return [event["type"] for batch in self.batches for event in batch]


def fast_config(**overrides: Any) -> AgentConfig:
    base: dict[str, Any] = {
        "manager_url": "http://mgr.test",
        "api_key": "key",
        "host_id": "PC-TEST",
        "heartbeat_interval_sec": 0.02,
        "network_interval_sec": 0.02,
        "process_interval_sec": 0.02,
        "flush_interval_sec": 0.01,
        "batch_size": 2,
        "request_timeout_sec": 1.0,
        # Phase 2 collectors are disabled here; dedicated tests cover them.
        "fim_enabled": False,
        "honeypot_enabled": False,
        "port_scan_enabled": False,
    }
    base.update(overrides)
    return AgentConfig(**base)


@pytest.fixture(autouse=True)
def _fast_backoff(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main_module, "SEND_BACKOFF_BASE_SEC", 0.01)
    monkeypatch.setattr(main_module, "SEND_BACKOFF_MAX_SEC", 0.02)


def test_iso_utc_handles_naive_and_aware() -> None:
    naive = datetime(2026, 12, 16, 9, 30, 0)
    assert iso_utc(naive) == "2026-12-16T09:30:00Z"
    aware = datetime(2026, 12, 16, 12, 30, 0, tzinfo=timezone(timedelta(hours=3, minutes=30)))
    assert iso_utc(aware) == "2026-12-16T09:00:00Z"
    assert iso_utc().endswith("Z")


def test_build_heartbeat_payload(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(main_module.platform, "node", lambda: "desk-" + "x" * 400)
    monkeypatch.setattr(main_module.platform, "system", lambda: "Windows")
    monkeypatch.setattr(main_module.platform, "release", lambda: "10.0.22631")
    monkeypatch.setattr(main_module.psutil, "boot_time", lambda: time.time() - 5000)
    monkeypatch.setattr(main_module.socket, "gethostname", lambda: "host-fallback")
    monkeypatch.setattr(main_module.getpass, "getuser", lambda: "ali")
    monkeypatch.setattr(main_module.network_monitor, "default_local_ip", lambda: "10.0.0.5")
    payload = build_heartbeat_payload(fast_config())
    assert payload["host_id"] == "PC-TEST"
    assert payload["os"] == "windows"
    assert payload["os_ver"] == "10.0.22631"
    assert payload["ip"] == "10.0.0.5"
    assert payload["user"] == "ali"
    assert payload["agent_version"]
    assert 4900 <= payload["uptime_sec"] <= 5100
    assert len(payload["machine"]) == 255


def test_build_heartbeat_payload_degrades_gracefully(monkeypatch) -> None:
    def boom(*args: Any, **kwargs: Any) -> Any:
        raise OSError("nope")

    monkeypatch.setattr(main_module.socket, "gethostname", boom)
    monkeypatch.setattr(
        main_module.psutil, "boot_time", lambda: (_ for _ in ()).throw(RuntimeError())
    )
    monkeypatch.setattr(main_module.getpass, "getuser", lambda: (_ for _ in ()).throw(KeyError()))
    monkeypatch.setattr(main_module.platform, "node", lambda: "")
    monkeypatch.setattr(main_module.network_monitor, "default_local_ip", lambda: "")
    payload = build_heartbeat_payload(fast_config())
    assert payload["machine"] == "PC-TEST"
    assert payload["uptime_sec"] is None
    assert payload["user"] is None
    assert payload["ip"] == ""


def test_queue_emit_drain_and_requeue() -> None:
    app = AgentApp(fast_config(), client=FakeClient())
    assert app.pending_count() == 0
    app.emit("network.sample", {"bytes_sent_delta": 5})
    first = app.emit("process.snapshot", {"total": 1})
    assert first is None
    assert app.pending_count() == 2
    batch = app._drain(10)
    assert [e["type"] for e in batch] == ["network.sample", "process.snapshot"]
    assert all(e["ts"].endswith("Z") for e in batch)
    assert app.pending_count() == 0
    assert app._drain(10) == []
    app._requeue_front(batch)
    app._requeue_front([])
    assert [e["type"] for e in app._drain(1)] == ["network.sample"]
    assert app.pending_count() == 1


def test_full_run_registers_emits_batches_and_flushes(monkeypatch) -> None:
    process_calls = {"n": 0}

    def process_collector(processes: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        process_calls["n"] += 1
        flagged = [{"pid": 9, "name": "evil.exe"}] if process_calls["n"] == 1 else []
        return {"total": 3}, flagged

    fake = FakeClient(
        heartbeat_script=[ApiError("down", status_code=503)],
        send_script=[ApiError("busy", status_code=503)],
    )
    app = AgentApp(
        fast_config(),
        client=fake,
        network_collector=lambda: {"total_conns": 2},
        process_collector=process_collector,
    )
    runner = threading.Thread(target=app.run, name="agent-runner")
    runner.start()
    assert wait_for(lambda: len(fake.delivered_types()) >= 5)
    app.stop()
    runner.join(timeout=5.0)
    assert not runner.is_alive()
    assert app._threads == []
    assert app.pending_count() == 0
    delivered = fake.delivered_types()
    assert delivered.count("network.sample") >= 2
    assert delivered.count("process.snapshot") >= 2
    assert "process.suspicious" in delivered
    assert fake.heartbeat_payloads[0]["host_id"] == "PC-TEST"
    assert 0 < len(fake.heartbeat_payloads)
    assert max(fake.send_calls) <= 2
    assert fake.closed is False  # injected client is not owned by the app


def test_unknown_agent_404_triggers_reregistration() -> None:
    fake = FakeClient(send_script=[ApiError("unknown agent", status_code=404)])
    config = fast_config(
        heartbeat_interval_sec=5.0,
        network_interval_sec=5.0,
        process_interval_sec=5.0,
        flush_interval_sec=0.03,
        batch_size=1,
    )
    app = AgentApp(config, client=fake)
    runner = threading.Thread(target=app.run, name="agent-runner")
    runner.start()
    assert wait_for(lambda: len(fake.heartbeat_payloads) >= 1)
    time.sleep(0.03)
    app.emit("process.suspicious", {"pid": 1, "name": "evil.exe"})
    assert wait_for(lambda: len(fake.batches) == 1)
    app.stop()
    runner.join(timeout=5.0)
    assert not runner.is_alive()
    assert len(fake.heartbeat_payloads) >= 2
    assert len(fake.send_calls) >= 2
    assert fake.delivered_types() == ["process.suspicious"]


@pytest.mark.parametrize("status_code", sorted(main_module.NON_RETRYABLE_CLIENT_ERRORS))
def test_permanently_rejected_batch_is_dropped(status_code: int) -> None:
    fake = FakeClient(send_script=[ApiError("rejected", status_code=status_code)])
    app = AgentApp(fast_config(), client=fake)
    app._ready.set()
    app.emit("network.sample", {"total_conns": 0})
    batch = app._drain(10)
    assert app._send_batch(batch) is True
    assert fake.batches == []
    assert app.pending_count() == 0


def test_retryable_error_retries_until_success() -> None:
    fake = FakeClient(send_script=[ApiError("busy", status_code=503)])
    app = AgentApp(fast_config(), client=fake)
    app._ready.set()
    app.emit("network.sample", {"total_conns": 0})
    batch = app._drain(10)
    assert app._send_batch(batch) is True
    assert fake.send_calls == [1, 1]
    assert fake.delivered_types() == ["network.sample"]
    assert app.pending_count() == 0


def test_stop_during_send_requeues_batch() -> None:
    fake = FakeClient()
    app = AgentApp(fast_config(), client=fake)
    app.stop_event.set()
    app.emit("network.sample", {"total_conns": 0})
    batch = app._drain(10)
    assert app._send_batch(batch) is False
    assert fake.send_calls == []
    assert app.pending_count() == 1


def test_repeated_401_waits_for_fresh_heartbeat() -> None:
    class RejectingClient(FakeClient):
        def __init__(self) -> None:
            super().__init__()
            self.calls = 0

        def send_events(self, events: list[dict[str, Any]]) -> dict[str, Any]:
            self.calls += 1
            if self.calls >= 3:
                app.stop_event.set()
            raise ApiError("token rejected", status_code=401)

    fake = RejectingClient()
    app = AgentApp(fast_config(), client=fake)
    app._ready.set()
    app.emit("network.sample", {"total_conns": 0})
    batch = app._drain(10)
    assert app._send_batch(batch) is False
    assert fake.calls == 3
    assert not app._ready.is_set()
    assert app._wake_heartbeat.is_set()
    assert app.pending_count() == 1


def test_heartbeat_loop_handles_unexpected_errors_until_stopped() -> None:
    fake = FakeClient(heartbeat_script=[RuntimeError("weird"), ApiError("down", status_code=503)])
    app = AgentApp(fast_config(heartbeat_interval_sec=0.01), client=fake)
    worker = threading.Thread(target=app._heartbeat_loop, name="heartbeat-test")
    worker.start()
    assert wait_for(lambda: len(fake.heartbeat_payloads) >= 3)
    app.stop()
    app._wake_heartbeat.set()
    worker.join(timeout=5.0)
    assert not worker.is_alive()
    assert app._ready.is_set()


def test_flush_remaining_drops_when_not_registered() -> None:
    fake = FakeClient()
    app = AgentApp(fast_config(), client=fake)
    app.emit("network.sample", {})
    app.emit("network.sample", {})
    app._flush_remaining()
    assert fake.send_calls == []
    assert app.pending_count() == 2


def test_flush_remaining_sends_batches_and_stops_on_error() -> None:
    fake = FakeClient(send_script=[None, ApiError("down", status_code=503)])
    app = AgentApp(fast_config(batch_size=2), client=fake)
    app._ready.set()
    for _ in range(3):
        app.emit("network.sample", {})
    app._flush_remaining()
    assert fake.send_calls == [2, 1]
    assert len(fake.batches) == 1
    assert app.pending_count() == 0  # the failing batch is dropped at shutdown


def test_start_is_idempotent(monkeypatch: pytest.MonkeyPatch) -> None:
    created: list[Any] = []

    class NoopThread:
        def __init__(self, target: Any, name: str, daemon: bool) -> None:
            created.append(name)
            self.name = name

        def start(self) -> None:
            pass

        def join(self, timeout: float | None = None) -> None:
            pass

        def is_alive(self) -> bool:
            return False

    monkeypatch.setattr(main_module.threading, "Thread", NoopThread)
    app = AgentApp(fast_config(), client=FakeClient())
    app.start()
    assert len(created) == 11
    assert {"fim", "honeypot", "port-scan", "usb", "dlp", "dns", "actions"} <= set(created)
    assert app._threads
    app.start()
    assert len(created) == 11


def test_phase2_loops_forward_events_to_queue() -> None:
    class FakeFim:
        using_watchdog = False

        def __init__(self) -> None:
            self.prepared = False
            self.stopped = False

        def prepare(self) -> None:
            self.prepared = True

        def poll(self) -> list[dict[str, Any]]:
            return [{"path": "/etc/passwd", "action": "modified", "sensitive": True}]

        def stop(self) -> None:
            self.stopped = True

    calls = {"n": 0}

    def provider() -> list[dict[str, Any]]:
        calls["n"] += 1
        if calls["n"] == 1:
            return [
                {"source_ip": "10.0.0.9", "port": 1000 + index, "direction": "inbound"}
                for index in range(12)
            ]
        return []

    fim = FakeFim()
    config = fast_config(
        fim_enabled=True,
        fim_interval_sec=0.01,
        port_scan_enabled=True,
        port_scan_interval_sec=0.01,
    )
    app = AgentApp(
        config,
        client=FakeClient(),
        fim_collector=fim,
        connection_provider=provider,
    )
    fim_thread = threading.Thread(target=app._fim_loop, name="fim-test")
    scan_thread = threading.Thread(target=app._port_scan_loop, name="scan-test")
    fim_thread.start()
    scan_thread.start()
    assert wait_for(lambda: app.pending_count() >= 13)
    app.stop()
    fim_thread.join(timeout=2.0)
    scan_thread.join(timeout=2.0)
    assert fim.prepared and fim.stopped
    events = app._drain(100)
    kinds = [event["type"] for event in events]
    assert kinds.count("fim.event") >= 1
    connections = [event["payload"] for event in events if event["type"] == "network.connection"]
    assert len(connections) == 12
    assert connections[-1]["scan_detected"] is True

    # Phase 5 collectors also stay disabled by default.
    phase5_defaults = fast_config()
    assert phase5_defaults.usb_control_enabled is False
    assert phase5_defaults.dlp_enabled is False
    assert phase5_defaults.dns_monitor_enabled is False

    # Disabled modules simply wait for stop without touching their collectors.
    for name in (
        "_fim_loop",
        "_honeypot_loop",
        "_port_scan_loop",
        "_usb_loop",
        "_dlp_loop",
        "_dns_loop",
    ):
        idle = AgentApp(fast_config(), client=FakeClient())
        thread = threading.Thread(target=getattr(idle, name))
        thread.start()
        time.sleep(0.02)
        assert thread.is_alive()
        idle.stop()
        thread.join(timeout=2.0)
        assert not thread.is_alive()


class RecordingExecutor:
    def __init__(self) -> None:
        self.executed: list[dict[str, Any]] = []
        self.closed = False

    def execute(self, action: dict[str, Any]) -> dict[str, Any]:
        self.executed.append(dict(action))
        if action.get("fail"):
            return {"status": "failed", "result": {}, "error": "boom"}
        return {"status": "completed", "result": {"ok": True}, "error": None}

    def close(self) -> None:
        self.closed = True


def action_config(**overrides: Any) -> AgentConfig:
    return fast_config(
        remote_actions_enabled=True,
        command_poll_interval_sec=0.02,
        **overrides,
    )


def test_actions_loop_executes_and_reports_pending_actions() -> None:
    executor = RecordingExecutor()
    fake = FakeClient(
        pending_script=[
            [
                {"id": "act_1", "kind": "kill_process", "params": {"pid": 5}},
                {"id": "act_2", "kind": "quarantine_file", "params": {}, "fail": True},
                {"kind": "kill_process"},
            ],
            [],
        ]
    )
    app = AgentApp(action_config(), client=fake, action_executor=executor)
    worker = threading.Thread(target=app._actions_loop, name="actions-test", daemon=True)
    worker.start()
    try:
        assert wait_for(lambda: len(fake.reported) >= 2 and fake.pending_calls >= 2)
    finally:
        app.stop()
        worker.join(timeout=5.0)
    assert not worker.is_alive()
    assert [item["id"] for item in executor.executed] == ["act_1", "act_2"]
    by_id = {item["action_id"]: item for item in fake.reported}
    assert by_id["act_1"]["status"] == "completed"
    assert by_id["act_1"]["result"] == {"ok": True}
    assert by_id["act_1"]["error"] is None
    assert by_id["act_2"]["status"] == "failed"
    assert by_id["act_2"]["error"] == "boom"


def test_actions_loop_survives_poll_and_report_errors() -> None:
    executor = RecordingExecutor()

    class FlakyClient(FakeClient):
        def report_action_result(self, action_id: str, **kwargs: Any) -> dict[str, Any]:
            raise ApiError("report failed", status_code=503)

    fake = FlakyClient(
        pending_script=[
            [{"id": "act_9", "kind": "kill_process"}],
            [],
        ]
    )
    app = AgentApp(action_config(), client=fake, action_executor=executor)
    worker = threading.Thread(target=app._actions_loop, name="actions-test", daemon=True)
    worker.start()
    try:
        assert wait_for(lambda: len(executor.executed) == 1 and fake.pending_calls >= 2)
    finally:
        app.stop()
        worker.join(timeout=5.0)
    assert not worker.is_alive()

    # Poll failures are also tolerated.
    broken = FakeClient(pending_script=[ApiError("down", status_code=503)])
    app2 = AgentApp(
        fast_config(remote_actions_enabled=True, command_poll_interval_sec=0.02), client=broken
    )
    worker2 = threading.Thread(target=app2._actions_loop, name="actions-test", daemon=True)
    worker2.start()
    try:
        assert wait_for(lambda: broken.pending_calls >= 2)
    finally:
        app2.stop()
        worker2.join(timeout=5.0)
    assert not worker2.is_alive()


def test_actions_loop_idles_when_disabled_and_is_woken_by_heartbeat() -> None:
    fake = FakeClient(
        heartbeat_script=[{"next_heartbeat_sec": 30, "pending_actions": 2}],
        pending_script=[[{"id": "act_wake", "kind": "kill_process"}], []],
    )
    executor = RecordingExecutor()
    app = AgentApp(
        action_config(heartbeat_interval_sec=5.0),
        client=fake,
        action_executor=executor,
    )
    threads = [
        threading.Thread(target=app._heartbeat_loop, name="heartbeat-test", daemon=True),
        threading.Thread(target=app._actions_loop, name="actions-test", daemon=True),
    ]
    for thread in threads:
        thread.start()
    try:
        assert wait_for(lambda: len(executor.executed) == 1)
        assert app._wake_actions.is_set() or fake.pending_calls >= 1
    finally:
        app.stop()
        for thread in threads:
            thread.join(timeout=5.0)
    for thread in threads:
        assert not thread.is_alive()

    idle_fake = FakeClient(pending_script=[[{"id": "act_never", "kind": "kill_process"}]])
    idle_executor = RecordingExecutor()
    idle = AgentApp(fast_config(), client=idle_fake, action_executor=idle_executor)
    worker = threading.Thread(target=idle._actions_loop, daemon=True)
    worker.start()
    try:
        time.sleep(0.03)
        assert worker.is_alive()
        assert idle_fake.pending_calls == 0
    finally:
        idle.stop()
        worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert idle_executor.executed == []


def test_run_closes_action_executor_on_shutdown() -> None:
    executor = RecordingExecutor()
    fake = FakeClient()
    app = AgentApp(fast_config(), client=fake, action_executor=executor)
    runner = threading.Thread(target=app.run, name="agent-runner", daemon=True)
    runner.start()
    try:
        assert wait_for(lambda: len(fake.heartbeat_payloads) >= 1)
    finally:
        app.stop()
        runner.join(timeout=5.0)
    assert not runner.is_alive()
    assert executor.closed is True
