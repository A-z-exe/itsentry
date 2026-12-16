"""Network monitoring: per-interval connection counts and byte deltas.

``collect_network_sample`` is a pure-ish collector around ``psutil`` (the
module can be injected for tests) and keeps the last counters so each sample
reports deltas since the previous sample.
"""

from __future__ import annotations

import logging
import socket
import threading
from collections.abc import Callable
from typing import Any

import psutil

logger = logging.getLogger(__name__)

MAX_LISTENING_PORTS = 50
MAX_TOP_REMOTES = 10

_lock = threading.Lock()
_previous_counters: tuple[int, int] | None = None


def reset_state() -> None:
    """Forget the previous byte counters (used by tests)."""
    global _previous_counters
    with _lock:
        _previous_counters = None


def _endpoint_text(address: Any) -> str | None:
    if not address:
        return None
    try:
        host, port = address[0], address[1]
    except (TypeError, IndexError):
        return None
    return f"{host}:{port}"


def _listening_ports(psutil_module: Any) -> list[int]:
    try:
        connections = psutil_module.net_connections(kind="inet")
    except (psutil_module.AccessDenied, psutil_module.Error, OSError):
        return []
    ports: set[int] = set()
    for conn in connections:
        if conn.status == psutil_module.CONN_LISTEN and conn.laddr:
            ports.add(int(conn.laddr.port))
    return sorted(ports)[:MAX_LISTENING_PORTS]


def _top_remotes(psutil_module: Any) -> list[dict[str, Any]]:
    """Return up to 10 established remote endpoints as lightweight dicts."""
    try:
        connections = psutil_module.net_connections(kind="inet")
    except (psutil_module.AccessDenied, psutil_module.Error, OSError):
        return []
    seen: dict[str, dict[str, Any]] = {}
    for conn in connections:
        if conn.status != psutil_module.CONN_ESTABLISHED or not conn.raddr:
            continue
        remote = _endpoint_text(conn.raddr)
        if remote is None or remote in seen:
            continue
        seen[remote] = {
            "remote": remote,
            "pid": conn.pid,
            "status": conn.status,
        }
        if len(seen) >= MAX_TOP_REMOTES:
            break
    return list(seen.values())


def collect_network_sample(psutil_module: Any = None) -> dict[str, Any]:
    """Collect one ``network.sample`` payload with byte deltas."""
    global _previous_counters
    module = psutil_module or psutil
    sent_delta = 0
    recv_delta = 0
    try:
        counters = module.net_io_counters()
    except (module.Error, OSError):
        counters = None

    with _lock:
        if counters is not None:
            current = (int(counters.bytes_sent), int(counters.bytes_recv))
            if _previous_counters is not None:
                sent_delta = max(0, current[0] - _previous_counters[0])
                recv_delta = max(0, current[1] - _previous_counters[1])
            _previous_counters = current

    try:
        connections = module.net_connections(kind="inet")
        total_conns = len(connections)
    except (module.AccessDenied, module.Error, OSError):
        total_conns = 0

    return {
        "total_conns": total_conns,
        "bytes_sent_delta": sent_delta,
        "bytes_recv_delta": recv_delta,
        "listening_ports": _listening_ports(module),
        "top": _top_remotes(module),
    }


def run(
    config: Any,
    emit: Callable[[str, dict[str, Any]], None],
    stop_event: threading.Event,
    *,
    collector: Callable[[Any], dict[str, Any]] = collect_network_sample,
) -> None:
    """Emit a ``network.sample`` every ``config.network_interval_sec`` until stopped."""
    while not stop_event.wait(config.network_interval_sec):
        try:
            sample = collector(None)
        except Exception:
            logger.exception("Network sample collection failed")
            continue
        emit("network.sample", sample)


def default_local_ip() -> str:
    """Best-effort local IP address without sending any packets."""
    try:
        return socket.gethostbyname(socket.gethostname())
    except OSError:
        return "127.0.0.1"
