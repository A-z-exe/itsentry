"""Tests for sentinel_agent.modules.honeypot."""

from __future__ import annotations

import socket
import threading
import time
from types import SimpleNamespace
from typing import Any

from sentinel_agent.modules import honeypot as hp


class FakeConn:
    def __init__(
        self,
        data: bytes = b"",
        *,
        recv_error: Exception | None = None,
        send_error: Exception | None = None,
        close_error: Exception | None = None,
    ) -> None:
        self.data = data
        self.recv_error = recv_error
        self.send_error = send_error
        self.close_error = close_error
        self.sent = b""
        self.closed = False
        self.timeout: float | None = None

    def settimeout(self, value: float) -> None:
        self.timeout = value

    def sendall(self, data: bytes) -> None:
        if self.send_error:
            raise self.send_error
        self.sent += data

    def recv(self, size: int) -> bytes:
        if self.recv_error:
            raise self.recv_error
        chunk, self.data = self.data[:size], self.data[size:]
        return chunk

    def close(self) -> None:
        self.closed = True
        if self.close_error:
            raise self.close_error


def _wait_for(predicate: Any, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _free_port() -> int:
    probe = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    probe.bind(("127.0.0.1", 0))
    port = probe.getsockname()[1]
    probe.close()
    return port


def test_service_names_and_username_extraction() -> None:
    assert hp.service_for_port(22) == "ssh"
    assert hp.service_for_port(23) == "telnet"
    assert hp.service_for_port(445) == "smb"
    assert hp.service_for_port(3389) == "rdp"
    assert hp.service_for_port(9999) == "tcp-9999"
    assert hp.extract_username(b"") is None
    assert hp.extract_username(b"login: root\n") == "root"
    assert hp.extract_username(b"username=Admin") == "Admin"
    assert hp.extract_username(b"user : bob_1") == "bob_1"
    assert hp.extract_username(b"hello there") is None
    assert hp.extract_username(b"login: " + b"a" * 300) == "a" * 64


def test_build_capture_payload_truncates_banner() -> None:
    payload = hp.build_capture_payload(22, "10.0.0.9", 4444, b"x" * 900)
    assert payload["port"] == 22
    assert payload["service"] == "ssh"
    assert payload["source_ip"] == "10.0.0.9"
    assert payload["source_port"] == 4444
    assert payload["bytes"] == hp.MAX_CAPTURE_BYTES
    assert len(payload["banner"]) == hp.MAX_CAPTURE_BYTES
    assert payload["username"] is None
    custom = hp.build_capture_payload(1234, "1.2.3.4", 1, b"login: eve", service="custom")
    assert custom["service"] == "custom"
    assert custom["username"] == "eve"


def test_handle_connection_captures_and_handles_errors() -> None:
    emitted: list[tuple[str, dict[str, Any]]] = []
    server = hp.Honeypot([22, 23], lambda kind, payload: emitted.append((kind, payload)))
    conn = FakeConn(b"login: root\n")
    server.handle_connection(conn, 22, ("10.1.1.5", 5000))
    assert conn.closed and conn.timeout == hp.CAPTURE_TIMEOUT_SEC
    assert conn.sent.startswith(b"SSH-2.0")
    kind, payload = emitted[0]
    assert kind == "honeypot.touch"
    assert payload["port"] == 22 and payload["source_ip"] == "10.1.1.5"
    assert payload["source_port"] == 5000
    assert payload["username"] == "root"
    assert payload["banner"] == "login: root"
    assert payload["bytes"] == len(b"login: root\n")

    # Errors while sending / reading / closing are swallowed, and an empty read
    # still produces a capture event.
    noisy = FakeConn(
        recv_error=OSError("reset"), send_error=OSError("broken pipe"), close_error=OSError("x")
    )
    server.handle_connection(noisy, 9999, ("10.1.1.6", 5001))
    assert emitted[-1][1]["port"] == 9999 and emitted[-1][1]["bytes"] == 0
    silent = FakeConn()
    server.handle_connection(silent, 445, ("10.1.1.7", 5002))
    assert emitted[-1][1]["service"] == "smb" and silent.sent == b""

    # An emitter failure must not escape the handler thread.
    def boom(*_args: Any) -> None:
        raise RuntimeError("emit failed")

    failing = hp.Honeypot([22], boom)
    crash = FakeConn(b"login: x")
    failing.handle_connection(crash, 22, ("10.1.1.8", 5003))
    assert crash.closed


def test_honeypot_skips_ports_that_fail_to_bind() -> None:
    class BrokenFactory:
        def __init__(self, *args: Any) -> None:
            pass

        def setsockopt(self, *args: Any) -> None:
            pass

        def settimeout(self, _value: float) -> None:
            pass

        def bind(self, _address: Any) -> None:
            raise OSError("address in use")

        def close(self) -> None:
            pass

    emitted: list[Any] = []
    server = hp.Honeypot([22, 23], lambda k, p: emitted.append(p), socket_factory=BrokenFactory)
    server.start()
    assert server.active_ports == []
    server.stop()
    assert emitted == []

    def raising_factory(*_args: Any, **_kwargs: Any) -> Any:
        raise OSError("cannot create socket")

    broken = hp.Honeypot([2222], lambda k, p: emitted.append(p), socket_factory=raising_factory)
    broken.start()
    assert broken.active_ports == []


def test_honeypot_real_listener_emits_touch() -> None:
    port = _free_port()
    emitted: list[tuple[str, dict[str, Any]]] = []
    lock = threading.Lock()

    def emit(kind: str, payload: dict[str, Any]) -> None:
        with lock:
            emitted.append((kind, payload))

    server = hp.Honeypot([port], emit, host="127.0.0.1")
    server.start()
    try:
        assert server.active_ports == [port]
        client = socket.create_connection(("127.0.0.1", port), timeout=2.0)
        try:
            client.settimeout(2.0)
            client.sendall(b"login: intruder\n")
            assert _wait_for(lambda: len(emitted) >= 1)
        finally:
            client.close()
        kind, payload = emitted[0]
        assert kind == "honeypot.touch"
        assert payload["port"] == port
        assert payload["source_ip"] == "127.0.0.1"
        assert payload["username"] == "intruder"
    finally:
        server.stop()
    assert server.active_ports == []


def test_run_disabled_waits_for_stop() -> None:
    stop = threading.Event()
    config = SimpleNamespace(honeypot_enabled=False, honeypot_ports=[22], honeypot_host="127.0.0.1")
    worker = threading.Thread(target=hp.run, args=(config, lambda k, p: None, stop))
    worker.start()
    time.sleep(0.03)
    assert worker.is_alive()
    stop.set()
    worker.join(timeout=2.0)
    assert not worker.is_alive()


def test_run_starts_and_stops_injected_honeypot() -> None:
    class FakeHoneypot:
        def __init__(self, active: bool) -> None:
            self.active = active
            self.started = False
            self.stopped = False

        @property
        def active_ports(self) -> list[int]:
            return [22] if self.active else []

        def start(self) -> None:
            self.started = True

        def stop(self) -> None:
            self.stopped = True

    config = SimpleNamespace(honeypot_enabled=True, honeypot_ports=[22], honeypot_host="0.0.0.0")
    fake = FakeHoneypot(active=True)
    stop = threading.Event()
    worker = threading.Thread(
        target=hp.run, args=(config, lambda k, p: None, stop), kwargs={"honeypot": fake}
    )
    worker.start()
    assert _wait_for(lambda: fake.started)
    stop.set()
    worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert fake.stopped

    empty = FakeHoneypot(active=False)
    stop2 = threading.Event()
    worker2 = threading.Thread(
        target=hp.run, args=(config, lambda k, p: None, stop2), kwargs={"honeypot": empty}
    )
    worker2.start()
    assert _wait_for(lambda: empty.started)
    stop2.set()
    worker2.join(timeout=2.0)
    assert not worker2.is_alive()
    assert empty.stopped
