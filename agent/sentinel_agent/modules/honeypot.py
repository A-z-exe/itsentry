"""TCP honeypot: fake listeners on SSH/Telnet/SMB/RDP ports logging captures.

Each configured port gets a lightweight listening socket. Any accepted
connection is recorded (source IP/port, service name, captured banner/username)
and emitted as a ``honeypot.touch`` event. Binding failures (a port already in
use, missing privileges, ...) are logged and skipped without stopping the
remaining listeners.
"""

from __future__ import annotations

import contextlib
import logging
import re
import socket
import threading
from collections.abc import Callable
from typing import Any

logger = logging.getLogger(__name__)

SERVICE_NAMES: dict[int, str] = {
    22: "ssh",
    23: "telnet",
    445: "smb",
    3389: "rdp",
}
SERVICE_BANNERS: dict[int, bytes] = {
    22: b"SSH-2.0-OpenSSH_8.9\r\n",
    23: b"login: ",
}
MAX_CAPTURE_BYTES = 512
ACCEPT_TIMEOUT_SEC = 0.2
CAPTURE_TIMEOUT_SEC = 0.2
USERNAME_PATTERN = re.compile(
    r"(?:login|username|user)\s*[:=]?\s*([A-Za-z0-9_.\-]{1,64})",
    re.IGNORECASE,
)


def service_for_port(port: int) -> str:
    """Return a friendly service name for a honeypot port."""
    return SERVICE_NAMES.get(int(port), f"tcp-{int(port)}")


def extract_username(data: bytes) -> str | None:
    """Best-effort username extraction from captured client bytes."""
    if not data:
        return None
    text = data[:MAX_CAPTURE_BYTES].decode("utf-8", errors="replace")
    match = USERNAME_PATTERN.search(text)
    if match:
        return match.group(1)[:64]
    return None


def build_capture_payload(
    port: int,
    source_ip: str,
    source_port: int,
    data: bytes = b"",
    *,
    service: str | None = None,
) -> dict[str, Any]:
    """Build the ``honeypot.touch`` payload for one captured connection."""
    captured = data[:MAX_CAPTURE_BYTES]
    banner = captured.decode("utf-8", errors="replace").strip()
    return {
        "port": int(port),
        "service": service or service_for_port(port),
        "source_ip": source_ip,
        "source_port": int(source_port),
        "banner": banner,
        "bytes": len(captured),
        "username": extract_username(captured),
    }


class Honeypot:
    """Owns the fake TCP listeners and emits ``honeypot.touch`` on connects."""

    def __init__(
        self,
        ports: list[int],
        emit: Callable[[str, dict[str, Any]], None],
        *,
        host: str = "0.0.0.0",
        socket_factory: Callable[..., socket.socket] | None = None,
    ) -> None:
        self.ports = list(dict.fromkeys(int(port) for port in ports))
        self.emit = emit
        self.host = host
        self._socket_factory = socket_factory or socket.socket
        self._sockets: dict[int, socket.socket] = {}
        self._threads: list[threading.Thread] = []
        self.stop_event = threading.Event()

    @property
    def active_ports(self) -> list[int]:
        """Ports that were successfully bound and are being served."""
        return sorted(self._sockets)

    def _bind_one(self, port: int) -> socket.socket | None:
        sock: socket.socket | None = None
        try:
            sock = self._socket_factory(socket.AF_INET, socket.SOCK_STREAM)
            sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            sock.settimeout(ACCEPT_TIMEOUT_SEC)
            sock.bind((self.host, port))
            sock.listen(8)
            return sock
        except OSError as exc:
            logger.warning(
                "Honeypot could not listen on port %s",
                port,
                extra={"extra_fields": {"port": port, "error": str(exc)}},
            )
            if sock is not None:
                with contextlib.suppress(OSError):
                    sock.close()
            return None

    def start(self) -> None:
        """Bind every configured port and start its accept loop."""
        for port in self.ports:
            sock = self._bind_one(port)
            if sock is None:
                continue
            self._sockets[port] = sock
            thread = threading.Thread(
                target=self._serve, args=(sock, port), name=f"honeypot-{port}", daemon=True
            )
            thread.start()
            self._threads.append(thread)

    def _capture(self, conn: socket.socket, port: int) -> bytes:
        with contextlib.suppress(OSError):
            conn.settimeout(CAPTURE_TIMEOUT_SEC)
        banner = SERVICE_BANNERS.get(port)
        if banner:
            with contextlib.suppress(OSError):
                conn.sendall(banner)
        try:
            data = conn.recv(MAX_CAPTURE_BYTES)
        except OSError:
            return b""
        return bytes(data or b"")[:MAX_CAPTURE_BYTES]

    def handle_connection(self, conn: Any, port: int, address: tuple[str, int]) -> None:
        """Capture one accepted connection and emit the touch event."""
        try:
            data = self._capture(conn, port)
            payload = build_capture_payload(port, str(address[0]), int(address[1]), data)
            self.emit("honeypot.touch", payload)
        except Exception:
            logger.exception("Honeypot failed to process a connection")
        finally:
            with contextlib.suppress(OSError):
                conn.close()

    def _serve(self, sock: socket.socket, port: int) -> None:
        while not self.stop_event.is_set():
            try:
                conn, address = sock.accept()
            except (TimeoutError, socket.timeout):
                continue
            except OSError:
                break
            self.handle_connection(conn, port, address)

    def stop(self) -> None:
        """Close all listeners so the accept loops exit."""
        self.stop_event.set()
        for sock in self._sockets.values():
            with contextlib.suppress(OSError):
                sock.close()
        for thread in self._threads:
            thread.join(timeout=1.0)
        self._sockets.clear()
        self._threads.clear()


def run(
    config: Any,
    emit: Callable[[str, dict[str, Any]], None],
    stop_event: threading.Event,
    *,
    honeypot: Honeypot | None = None,
) -> None:
    """Run the honeypot listeners until *stop_event* is set."""
    if not getattr(config, "honeypot_enabled", True):
        stop_event.wait()
        return
    server = honeypot or Honeypot(
        list(getattr(config, "honeypot_ports", []) or []),
        emit,
        host=getattr(config, "honeypot_host", "0.0.0.0") or "0.0.0.0",
    )
    server.start()
    try:
        if not server.active_ports:
            logger.warning("Honeypot could not bind any port; all listeners were skipped")
        while not stop_event.wait(0.5):
            pass
    finally:
        server.stop()
        stop_event.set()
