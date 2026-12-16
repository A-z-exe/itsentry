"""Tests for sentinel_agent.modules.port_scan."""

from __future__ import annotations

import threading
import time
from collections import namedtuple
from types import SimpleNamespace
from typing import Any

from sentinel_agent.modules import port_scan as ps

RawConn = namedtuple("RawConn", "fd family type laddr raddr status pid")


def _wait_for(predicate: Any, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


def _collector_config(**overrides: Any) -> SimpleNamespace:
    base: dict[str, Any] = {
        "port_scan_enabled": True,
        "port_scan_threshold_ports": 10,
        "port_scan_window_sec": 5.0,
        "port_scan_interval_sec": 0.01,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def test_endpoint_parsing() -> None:
    assert ps._endpoint(("10.0.0.1", 80)) == ("10.0.0.1", 80)
    assert ps._endpoint(("10.0.0.1", 80, 0, 0)) == ("10.0.0.1", 80)
    assert ps._endpoint(None) is None
    assert ps._endpoint(()) is None
    assert ps._endpoint(("only-ip",)) is None
    assert ps._endpoint(("ip", "not-a-port")) is None


def test_collect_connections_inbound_outbound_and_filtering() -> None:
    raw = [
        RawConn(1, 2, 1, ("10.0.0.5", 22), ("198.51.100.7", 40000), "ESTABLISHED", 10),
        RawConn(2, 2, 1, ("10.0.0.5", 44444), ("203.0.113.9", 8080), "ESTABLISHED", 11),
        RawConn(3, 2, 1, ("10.0.0.5", 44445), ("203.0.113.9", 8081), "SYN_SENT", None),
        RawConn(4, 2, 1, ("10.0.0.5", 44446), ("203.0.113.9", 8080), "ESTABLISHED", 12),
        RawConn(5, 2, 1, ("10.0.0.5", 3389), ("198.51.100.8", 5555), "ESTABLISHED", 13),
        RawConn(6, 2, 1, ("10.0.0.5", 80), ("0.0.0.0", 0), "LISTEN", 14),
        RawConn(7, 2, 1, ("10.0.0.5", 53), (), "ESTABLISHED", 15),
        RawConn(8, 2, 1, ("10.0.0.5", 9999), ("192.0.2.1", 443), "TIME_WAIT", 16),
        RawConn(9, 2, 1, ("10.0.0.5", 4000), ("192.0.2.2", 80), "ESTABLISHED", None),
        RawConn(10, 2, 1, ("10.0.0.5", 22), ("0.0.0.0", 0), "LISTEN", 20),
        RawConn(11, 2, 1, ("10.0.0.5", 3389), ("0.0.0.0", 0), "LISTEN", 21),
    ]
    results = ps.collect_connections(raw)
    by_key = {(item["source_ip"], item["port"]): item for item in results}
    assert ("198.51.100.7", 22) in by_key
    inbound = by_key[("198.51.100.7", 22)]
    assert inbound["direction"] == "inbound"
    assert inbound["remote_port"] == 40000 and inbound["local_port"] == 22
    assert ("198.51.100.8", 3389) in by_key
    assert by_key[("198.51.100.8", 3389)]["direction"] == "inbound"
    assert ("10.0.0.5", 8080) in by_key
    assert by_key[("10.0.0.5", 8080)]["direction"] == "outbound"
    assert ("10.0.0.5", 8081) in by_key
    assert by_key[("10.0.0.5", 8081)]["status"] == "SYN_SENT"
    assert len(results) == 5
    # The explicit listen port marks connections to 3389 as inbound.
    explicit = ps.collect_connections(
        [
            RawConn(1, 2, 1, ("10.0.0.5", 3389), ("198.51.100.8", 5555), "ESTABLISHED", 1),
            RawConn(2, 2, 1, ("10.0.0.5", 9999), ("192.0.2.1", 443), "TIME_WAIT", 2),
        ],
        listen_ports=[3389],
    )
    assert [(item["source_ip"], item["port"], item["direction"]) for item in explicit] == [
        ("198.51.100.8", 3389, "inbound")
    ]
    # Duplicate (source, port) observations are collapsed.
    duplicate = ps.collect_connections(
        [
            RawConn(1, 2, 1, ("10.0.0.5", 40000), ("192.0.2.2", 80), "ESTABLISHED", 1),
            RawConn(2, 2, 1, ("10.0.0.5", 40001), ("192.0.2.2", 80), "ESTABLISHED", 2),
        ]
    )
    assert len(duplicate) == 1
    assert "pid" in duplicate[0]


def test_collect_connections_defaults_to_psutil(monkeypatch: Any) -> None:
    fake = [RawConn(1, 2, 1, ("10.0.0.5", 50000), ("192.0.2.2", 443), "ESTABLISHED", 1)]
    monkeypatch.setattr(ps.psutil, "net_connections", lambda kind="inet": fake)
    results = ps.collect_connections()
    assert results[0]["port"] == 443 and results[0]["source_ip"] == "10.0.0.5"


def test_detector_counts_distinct_ports_in_sliding_window() -> None:
    detector = ps.PortScanDetector(threshold_ports=10, window_sec=5.0)
    for index, port in enumerate(range(1, 11)):
        assert detector.observe("198.51.100.7", port, ts=100.0 + index * 0.1) == index + 1
    assert detector.observe("198.51.100.7", 1, ts=100.95) == 10  # duplicate port, still 10
    assert detector.is_scan("198.51.100.7", 11, ts=101.0) is True
    assert detector.observe("198.51.100.7", 12, ts=101.0) == 12
    # Different source keeps its own window.
    assert detector.observe("198.51.100.8", 80, ts=101.0) == 1
    # Once old observations fall out of the window the count drops again.
    assert detector.observe("198.51.100.7", 13, ts=107.0) == 1
    detector.reset()
    assert detector.observe("198.51.100.7", 1, ts=107.0) == 1
    clamped = ps.PortScanDetector(threshold_ports=0, window_sec=0.0)
    assert clamped.threshold_ports == 1 and clamped.window_sec == 0.1


def test_run_emits_new_connections_and_flags_scans() -> None:
    batches: list[list[dict[str, Any]]] = [
        [
            {"source_ip": "198.51.100.7", "port": 1000 + index, "direction": "inbound"}
            for index in range(12)
        ]
        + [{"source_ip": "", "port": 1}, {"source_ip": "198.51.100.7", "port": "bad"}],
        [
            {"source_ip": "198.51.100.7", "port": 1000 + index, "direction": "inbound"}
            for index in range(12)
        ],
        [{"source_ip": "198.51.100.7", "port": 2000, "direction": "inbound"}],
    ]
    emitted: list[tuple[str, dict[str, Any]]] = []
    stop = threading.Event()
    clock_values = iter([0.0, 1.0, 2.0, 3.0, 4.0, 5.0])

    def provider() -> list[dict[str, Any]]:
        return batches.pop(0) if batches else []

    worker = threading.Thread(
        target=ps.run,
        args=(_collector_config(), lambda k, p: emitted.append((k, p)), stop),
        kwargs={"provider": provider, "clock": lambda: next(clock_values, 10.0)},
    )
    worker.start()
    assert _wait_for(lambda: len(emitted) >= 13)
    time.sleep(0.05)
    stop.set()
    worker.join(timeout=2.0)
    assert not worker.is_alive()
    payloads = [payload for _, payload in emitted]
    assert len(payloads) == 13
    assert all(kind == "network.connection" for kind, _ in emitted)
    flagged_ports = [item["port"] for item in payloads if item["scan_detected"]]
    assert flagged_ports == [1010, 1011, 2000]
    assert payloads[-1]["port"] == 2000


def test_run_handles_provider_errors_and_disabled_mode(monkeypatch: Any) -> None:
    calls = {"n": 0}

    def flaky() -> list[dict[str, Any]]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("psutil failed")
        return [{"source_ip": "10.0.0.1", "port": 443}]

    emitted: list[Any] = []
    stop = threading.Event()
    worker = threading.Thread(
        target=ps.run,
        args=(_collector_config(), lambda k, p: emitted.append(p), stop),
        kwargs={"provider": flaky},
    )
    worker.start()
    assert _wait_for(lambda: len(emitted) == 1)
    stop.set()
    worker.join(timeout=2.0)
    assert not worker.is_alive()

    # Default provider path is exercised via monkeypatched collect_connections.
    monkeypatch.setattr(ps, "collect_connections", lambda: [{"source_ip": "10.0.0.2", "port": 22}])
    emitted_default: list[dict[str, Any]] = []
    stop2 = threading.Event()
    worker2 = threading.Thread(
        target=ps.run,
        args=(_collector_config(), lambda k, p: emitted_default.append(p), stop2),
    )
    worker2.start()
    assert _wait_for(lambda: len(emitted_default) == 1)
    stop2.set()
    worker2.join(timeout=2.0)
    assert emitted_default[0]["port"] == 22

    stop3 = threading.Event()
    disabled = threading.Thread(
        target=ps.run,
        args=(_collector_config(port_scan_enabled=False), lambda k, p: None, stop3),
    )
    disabled.start()
    time.sleep(0.03)
    assert disabled.is_alive()
    stop3.set()
    disabled.join(timeout=2.0)
    assert not disabled.is_alive()
