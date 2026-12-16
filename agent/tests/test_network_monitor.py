"""Tests for sentinel_agent.modules.network_monitor."""

from __future__ import annotations

import socket
import threading
from collections import namedtuple
from types import SimpleNamespace
from typing import Any

import psutil
import pytest

from sentinel_agent.modules import network_monitor as nm

Addr = namedtuple("Addr", "ip port")


class FakePsutil:
    """Minimal stand-in for the parts of psutil used by network_monitor."""

    Error = psutil.Error
    AccessDenied = psutil.AccessDenied
    CONN_LISTEN = "LISTEN"
    CONN_ESTABLISHED = "ESTABLISHED"

    def __init__(
        self,
        counters: Any = None,
        connections: list[Any] | None = None,
        counters_error: Exception | None = None,
        connections_error: Exception | None = None,
    ) -> None:
        self._counters = counters
        self._connections = connections or []
        self._counters_error = counters_error
        self._connections_error = connections_error

    def net_io_counters(self) -> Any:
        if self._counters_error is not None:
            raise self._counters_error
        return self._counters

    def net_connections(self, kind: str = "inet") -> list[Any]:
        assert kind == "inet"
        if self._connections_error is not None:
            raise self._connections_error
        return self._connections


def conn(status: str, lport: int = 0, raddr: Any = None, pid: int = 10) -> Any:
    laddr = Addr("0.0.0.0", lport) if lport else None
    return SimpleNamespace(status=status, laddr=laddr, raddr=raddr, pid=pid)


@pytest.fixture(autouse=True)
def _reset() -> None:
    nm.reset_state()


def test_first_sample_has_no_delta_and_second_reports_deltas() -> None:
    fake = FakePsutil(
        counters=SimpleNamespace(bytes_sent=1000, bytes_recv=500),
        connections=[
            conn("LISTEN", lport=22),
            conn("LISTEN", lport=22),
            conn("LISTEN", lport=443),
            conn("ESTABLISHED", lport=5000, raddr=Addr("1.2.3.4", 443), pid=42),
        ],
    )
    first = nm.collect_network_sample(fake)
    assert first["bytes_sent_delta"] == 0
    assert first["bytes_recv_delta"] == 0
    assert first["total_conns"] == 4
    assert first["listening_ports"] == [22, 443]
    assert first["top"] == [{"remote": "1.2.3.4:443", "pid": 42, "status": "ESTABLISHED"}]

    fake._counters = SimpleNamespace(bytes_sent=2500, bytes_recv=1500)
    second = nm.collect_network_sample(fake)
    assert second["bytes_sent_delta"] == 1500
    assert second["bytes_recv_delta"] == 1000


def test_counter_reset_never_yields_negative_delta() -> None:
    fake = FakePsutil(counters=SimpleNamespace(bytes_sent=5000, bytes_recv=5000))
    nm.collect_network_sample(fake)
    fake._counters = SimpleNamespace(bytes_sent=100, bytes_recv=100)
    sample = nm.collect_network_sample(fake)
    assert sample["bytes_sent_delta"] == 0
    assert sample["bytes_recv_delta"] == 0


def test_counters_failure_is_tolerated() -> None:
    fake = FakePsutil(counters_error=psutil.AccessDenied(), connections=[conn("ESTABLISHED")])
    sample = nm.collect_network_sample(fake)
    assert sample["bytes_sent_delta"] == 0
    assert sample["total_conns"] == 1
    assert sample["top"] == []  # no remote address


def test_connections_failure_is_tolerated() -> None:
    fake = FakePsutil(
        counters=SimpleNamespace(bytes_sent=10, bytes_recv=10),
        connections_error=psutil.AccessDenied(),
    )
    sample = nm.collect_network_sample(fake)
    assert sample["total_conns"] == 0
    assert sample["listening_ports"] == []
    assert sample["top"] == []


def test_connection_oserror_is_tolerated() -> None:
    fake = FakePsutil(connections_error=OSError("boom"))
    sample = nm.collect_network_sample(fake)
    assert sample["top"] == []


def test_ports_and_remotes_are_capped() -> None:
    ports = [conn("LISTEN", lport=1000 + i) for i in range(80)]
    remotes = [conn("ESTABLISHED", raddr=Addr(f"10.0.0.{i}", 443), pid=i) for i in range(30)] + [
        conn("ESTABLISHED", raddr=Addr("10.0.0.1", 443), pid=999)
    ]
    fake = FakePsutil(counters=None, connections=ports + remotes)
    sample = nm.collect_network_sample(fake)
    assert len(sample["listening_ports"]) == nm.MAX_LISTENING_PORTS
    assert len(sample["top"]) == nm.MAX_TOP_REMOTES
    # Duplicate remotes keep the first pid, and listening connections are skipped.
    assert sample["top"][0] == {"remote": "10.0.0.0:443", "pid": 0, "status": "ESTABLISHED"}


def test_endpoint_text_handles_bad_addresses() -> None:
    assert nm._endpoint_text(None) is None
    assert nm._endpoint_text(("only-one",)) is None
    assert nm._endpoint_text(Addr("1.1.1.1", 53)) == "1.1.1.1:53"


def test_listening_ports_ignores_missing_laddr() -> None:
    weird = SimpleNamespace(status="LISTEN", laddr=None, raddr=None, pid=1)
    fake = FakePsutil(connections=[weird])
    assert nm.collect_network_sample(fake)["listening_ports"] == []


def test_network_run_emits_samples_until_stopped() -> None:
    config = SimpleNamespace(network_interval_sec=0.01)
    stop = threading.Event()
    emitted: list[tuple[str, dict[str, Any]]] = []

    def emit(event_type: str, payload: dict[str, Any]) -> None:
        emitted.append((event_type, payload))
        stop.set()

    nm.run(config, emit, stop, collector=lambda _: {"total_conns": 3})
    assert emitted == [("network.sample", {"total_conns": 3})]


def test_network_run_survives_collector_errors() -> None:
    config = SimpleNamespace(network_interval_sec=0.01)
    stop = threading.Event()
    emitted: list[str] = []
    calls = {"n": 0}

    def collector(_: Any) -> dict[str, Any]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("flaky")
        return {"total_conns": 1}

    def emit(event_type: str, payload: dict[str, Any]) -> None:
        emitted.append(event_type)
        stop.set()

    nm.run(config, emit, stop, collector=collector)
    assert calls["n"] == 2
    assert emitted == ["network.sample"]


def test_default_local_ip(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(socket, "gethostbyname", lambda name: "10.1.2.3")
    assert nm.default_local_ip() == "10.1.2.3"

    def boom(name: str) -> str:
        raise OSError("dns unavailable")

    monkeypatch.setattr(socket, "gethostbyname", boom)
    assert nm.default_local_ip() == "127.0.0.1"
