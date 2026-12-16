"""Port-scan detection: > N distinct destination ports within a sliding window.

The collector watches established / in-progress TCP connections and emits a
``network.connection`` event for every newly observed ``(source_ip, port)``
pair. ``source_ip`` is the initiator (remote host for inbound connections to a
listening port, local IP for outbound connections) and ``port`` is the port
being probed, so the Manager's threshold rule can group by ``source_ip`` and
count distinct ``port`` values over its window.
"""

from __future__ import annotations

import logging
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from typing import Any

import psutil

logger = logging.getLogger(__name__)

TRACKED_STATES = {"ESTABLISHED", "SYN_SENT"}


def _endpoint(value: Any) -> tuple[str, int] | None:
    if not value:
        return None
    try:
        return str(value[0]), int(value[1])
    except (TypeError, IndexError, ValueError):
        return None


def collect_connections(
    connections: Iterable[Any] | None = None,
    listen_ports: Iterable[int] | None = None,
) -> list[dict[str, Any]]:
    """Normalize raw psutil-style TCP connections into connection payloads."""
    raw = (
        list(connections) if connections is not None else list(psutil.net_connections(kind="inet"))
    )
    parsed: list[tuple[tuple[str, int] | None, tuple[str, int] | None, str, Any]] = []
    listening: set[int] = set(int(port) for port in (listen_ports or ()))
    for conn in raw:
        laddr = _endpoint(getattr(conn, "laddr", None))
        raddr = _endpoint(getattr(conn, "raddr", None))
        status = str(getattr(conn, "status", "") or "").upper()
        parsed.append((laddr, raddr, status, getattr(conn, "pid", None)))
        if status == "LISTEN" and laddr:
            listening.add(laddr[1])
    results: dict[tuple[str, int], dict[str, Any]] = {}
    for laddr, raddr, status, pid in parsed:
        if laddr is None or raddr is None or status not in TRACKED_STATES:
            continue
        local_ip, local_port = laddr
        remote_ip, remote_port = raddr
        inbound = local_port in listening
        source_ip, port = (remote_ip, local_port) if inbound else (local_ip, remote_port)
        key = (source_ip, port)
        if key in results:
            continue
        results[key] = {
            "source_ip": source_ip,
            "port": port,
            "direction": "inbound" if inbound else "outbound",
            "local_ip": local_ip,
            "local_port": local_port,
            "remote_ip": remote_ip,
            "remote_port": remote_port,
            "status": status,
            "pid": pid,
        }
    return list(results.values())


class PortScanDetector:
    """Sliding-window counter of distinct ports per source IP."""

    def __init__(self, threshold_ports: int = 10, window_sec: float = 5.0) -> None:
        self.threshold_ports = max(1, int(threshold_ports))
        self.window_sec = max(0.1, float(window_sec))
        self._observations: dict[str, deque[tuple[float, int]]] = {}
        self._lock = threading.Lock()

    def reset(self) -> None:
        """Forget all recorded observations."""
        with self._lock:
            self._observations.clear()

    def observe(self, source_ip: str, port: int, ts: float | None = None) -> int:
        """Record one probed port and return the distinct-port count in window."""
        now = time.monotonic() if ts is None else float(ts)
        with self._lock:
            bucket = self._observations.setdefault(str(source_ip), deque())
            bucket.append((now, int(port)))
            cutoff = now - self.window_sec
            while bucket and bucket[0][0] < cutoff:
                bucket.popleft()
            return len({port_value for _, port_value in bucket})

    def is_scan(self, source_ip: str, port: int, ts: float | None = None) -> bool:
        """Record one port and report whether the source exceeds the threshold."""
        return self.observe(source_ip, port, ts) > self.threshold_ports


def run(
    config: Any,
    emit: Callable[[str, dict[str, Any]], None],
    stop_event: threading.Event,
    *,
    provider: Callable[[], list[dict[str, Any]]] | None = None,
    detector: PortScanDetector | None = None,
    clock: Callable[[], float] = time.monotonic,
) -> None:
    """Emit ``network.connection`` events for newly seen connections."""
    if not getattr(config, "port_scan_enabled", True):
        stop_event.wait()
        return
    scan_detector = detector or PortScanDetector(
        getattr(config, "port_scan_threshold_ports", 10),
        getattr(config, "port_scan_window_sec", 5.0),
    )
    interval = float(getattr(config, "port_scan_interval_sec", 2.0))
    previous: set[tuple[str, int]] = set()
    while not stop_event.wait(interval):
        try:
            connections = provider() if provider is not None else collect_connections()
        except Exception:
            logger.exception("Connection collection failed")
            continue
        current: set[tuple[str, int]] = set()
        now = clock()
        for conn in connections:
            source_ip = str(conn.get("source_ip") or "").strip()
            try:
                port = int(conn.get("port"))
            except (TypeError, ValueError):
                continue
            if not source_ip:
                continue
            key = (source_ip, port)
            if key in current:
                continue
            current.add(key)
            distinct = scan_detector.observe(source_ip, port, now)
            if key in previous:
                continue
            payload = dict(conn)
            payload["port"] = port
            payload["scan_detected"] = distinct > scan_detector.threshold_ports
            if payload["scan_detected"]:
                logger.warning(
                    "Port scan detected",
                    extra={
                        "extra_fields": {
                            "source_ip": source_ip,
                            "distinct_ports": distinct,
                            "window_sec": scan_detector.window_sec,
                        }
                    },
                )
            emit("network.connection", payload)
        previous = current
