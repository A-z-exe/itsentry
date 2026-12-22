"""Sentinel agent entry point: heartbeat, collectors, batching sender.

Run with ``python -m sentinel_agent.main -c config.yaml``. The agent registers
with the Manager through heartbeats, emits ``network.sample`` /
``process.snapshot`` / ``process.suspicious`` telemetry from background
collector threads, and ships events in batches through a queue with retry and
exponential backoff. Every thread stops cleanly on ``stop()`` / SIGINT / SIGTERM.
"""

from __future__ import annotations

import argparse
import getpass
import logging
import platform
import signal
import socket
import sys
import threading
import time
from collections import deque
from datetime import datetime, timezone
from typing import Any

import psutil

from sentinel_agent import __version__
from sentinel_agent.config import AgentConfig, load_config
from sentinel_agent.modules import (
    actions,
    dlp,
    dns_monitor,
    file_integrity,
    honeypot,
    network_monitor,
    port_scan,
    process_monitor,
    usb_control,
)
from sentinel_agent.utils.api_client import ApiClient, ApiError
from sentinel_agent.utils.logging import configure_logging

logger = logging.getLogger(__name__)

SEND_BACKOFF_BASE_SEC = 2.0
SEND_BACKOFF_MAX_SEC = 30.0
JOIN_TIMEOUT_SEC = 5.0
NON_RETRYABLE_CLIENT_ERRORS = {400, 403, 405, 409, 413, 422}


def iso_utc(ts: datetime | None = None) -> str:
    """Format a UTC timestamp as ISO-8601 with a trailing ``Z``."""
    moment = ts or datetime.now(timezone.utc)
    if moment.tzinfo is None:
        moment = moment.replace(tzinfo=timezone.utc)
    return moment.astimezone(timezone.utc).isoformat().replace("+00:00", "Z")


def _truncate(value: str, limit: int) -> str:
    return value if len(value) <= limit else value[: limit - 1] + "…"


def build_heartbeat_payload(config: AgentConfig) -> dict[str, Any]:
    """Collect local machine metadata for ``POST /agents/heartbeat``."""
    try:
        hostname = socket.gethostname()
    except OSError:
        hostname = config.host_id
    try:
        uptime_sec: int | None = max(0, int(time.time() - psutil.boot_time()))
    except Exception:
        uptime_sec = None
    try:
        username: str | None = getpass.getuser()
    except Exception:
        username = None
    return {
        "host_id": config.host_id,
        "machine": _truncate(platform.node() or hostname or config.host_id, 255),
        "os": _truncate(platform.system().lower() or "unknown", 64),
        "os_ver": _truncate(platform.release() or "", 128),
        "ip": _truncate(network_monitor.default_local_ip() or "", 64),
        "uptime_sec": uptime_sec,
        "agent_version": _truncate(__version__, 32),
        "user": _truncate(username, 128) if username else None,
    }


class AgentApp:
    """Owns the collector threads, the event queue and the batch sender."""

    def __init__(
        self,
        config: AgentConfig,
        *,
        client: ApiClient | None = None,
        network_collector: Any = None,
        process_collector: Any = None,
        fim_collector: Any = None,
        honeypot_server: Any = None,
        connection_provider: Any = None,
        action_executor: Any = None,
    ) -> None:
        self.config = config
        self._owns_client = client is None
        self.client = client or ApiClient(config)
        self._network_collector = network_collector or network_monitor.collect_network_sample
        self._process_collector = process_collector or process_monitor.collect_processes
        self._fim_collector = fim_collector
        self._honeypot_server = honeypot_server
        self._connection_provider = connection_provider
        self._action_executor = action_executor or actions.ActionExecutor(config)

        self.stop_event = threading.Event()
        self._ready = threading.Event()  # set once a heartbeat succeeded
        self._events: deque[dict[str, Any]] = deque()
        self._events_lock = threading.Lock()
        self._wake_sender = threading.Event()
        self._wake_heartbeat = threading.Event()
        self._wake_actions = threading.Event()
        self._threads: list[threading.Thread] = []

    # ------------------------------------------------------------------ queue
    def pending_count(self) -> int:
        """Number of events waiting to be sent."""
        with self._events_lock:
            return len(self._events)

    def emit(
        self,
        event_type: str,
        payload: dict[str, Any],
        ts: datetime | None = None,
    ) -> None:
        """Queue one telemetry event for delivery."""
        event = {"ts": iso_utc(ts), "type": event_type, "payload": payload}
        with self._events_lock:
            self._events.append(event)
        self._wake_sender.set()

    def _drain(self, max_items: int) -> list[dict[str, Any]]:
        with self._events_lock:
            taken: list[dict[str, Any]] = []
            while self._events and len(taken) < max_items:
                taken.append(self._events.popleft())
            return taken

    def _requeue_front(self, batch: list[dict[str, Any]]) -> None:
        if not batch:
            return
        with self._events_lock:
            self._events.extendleft(reversed(batch))
        self._wake_sender.set()

    # ------------------------------------------------------------------ loops
    def _heartbeat_loop(self) -> None:
        interval = self.config.heartbeat_interval_sec
        while not self.stop_event.is_set():
            try:
                response = self.client.heartbeat(build_heartbeat_payload(self.config))
                if not self._ready.is_set():
                    logger.info(
                        "Agent registered with Manager",
                        extra={
                            "extra_fields": {
                                "host_id": self.config.host_id,
                                "next_heartbeat_sec": response.get("next_heartbeat_sec"),
                            }
                        },
                    )
                self._ready.set()
                if response.get("pending_actions"):
                    self._wake_actions.set()
                wait_for = interval
            except ApiError as exc:
                logger.warning(
                    "Heartbeat failed",
                    extra={
                        "extra_fields": {
                            "host_id": self.config.host_id,
                            "status_code": exc.status_code,
                            "error": str(exc),
                        }
                    },
                )
                wait_for = min(interval, 5.0)
            except Exception:
                logger.exception("Unexpected heartbeat error")
                wait_for = min(interval, 5.0)
            self._wake_heartbeat.wait(timeout=wait_for)
            self._wake_heartbeat.clear()

    def _network_loop(self) -> None:
        network_monitor.run(
            self.config,
            self.emit,
            self.stop_event,
            collector=lambda _: self._network_collector(),
        )

    def _process_loop(self) -> None:
        process_monitor.run(
            self.config,
            self.emit,
            self.stop_event,
            collector=lambda processes: self._process_collector(processes),
        )

    def _fim_loop(self) -> None:
        file_integrity.run(self.config, self.emit, self.stop_event, collector=self._fim_collector)

    def _honeypot_loop(self) -> None:
        honeypot.run(self.config, self.emit, self.stop_event, honeypot=self._honeypot_server)

    def _port_scan_loop(self) -> None:
        port_scan.run(self.config, self.emit, self.stop_event, provider=self._connection_provider)

    def _usb_loop(self) -> None:
        usb_control.run(self.config, self.emit, self.stop_event)

    def _dlp_loop(self) -> None:
        dlp.run(self.config, self.emit, self.stop_event)

    def _dns_loop(self) -> None:
        dns_monitor.run(self.config, self.emit, self.stop_event)

    def _handle_action(self, action: dict[str, Any]) -> None:
        """Execute one remote action and report its terminal result to the Manager."""
        action_id = action.get("id")
        if not isinstance(action_id, str) or not action_id:
            logger.warning("Ignoring remote action without an id")
            return
        outcome = self._action_executor.execute(action)
        logger.info(
            "Remote action executed",
            extra={
                "extra_fields": {
                    "action_id": action_id,
                    "kind": action.get("kind"),
                    "status": outcome.get("status"),
                }
            },
        )
        try:
            self.client.report_action_result(
                action_id,
                status=str(outcome.get("status") or "failed"),
                result=outcome.get("result") or {},
                error=outcome.get("error"),
            )
        except ApiError as exc:
            logger.warning(
                "Could not report remote action result",
                extra={
                    "extra_fields": {
                        "action_id": action_id,
                        "status_code": exc.status_code,
                        "error": str(exc),
                    }
                },
            )

    def _poll_actions_once(self) -> int:
        """Fetch and execute pending remote actions; return how many were handled."""
        pending = self.client.get_pending_actions()
        for action in pending:
            if self.stop_event.is_set():
                break
            self._handle_action(action)
        return len(pending)

    def _actions_loop(self) -> None:
        interval = max(0.05, float(self.config.command_poll_interval_sec))
        while not self.stop_event.is_set():
            if not self.config.remote_actions_enabled:
                # Keep the thread alive but idle so start/stop stay uniform.
                self.stop_event.wait(timeout=interval)
                continue
            try:
                handled = self._poll_actions_once()
                wait_for = 0.0 if handled else interval
            except ApiError as exc:
                logger.warning(
                    "Remote action poll failed",
                    extra={
                        "extra_fields": {
                            "status_code": exc.status_code,
                            "error": str(exc),
                        }
                    },
                )
                wait_for = min(interval, 5.0)
            except Exception:
                logger.exception("Unexpected remote action poll error")
                wait_for = min(interval, 5.0)
            if wait_for > 0:
                self._wake_actions.wait(timeout=wait_for)
                self._wake_actions.clear()
            else:
                self.stop_event.wait(timeout=0.01)

    def _send_batch(self, batch: list[dict[str, Any]]) -> bool:
        """Deliver one batch; return True when it is done or permanently rejected."""
        attempt = 0
        while not self.stop_event.is_set():
            try:
                self.client.send_events(batch)
                return True
            except ApiError as exc:
                attempt += 1
                if exc.status_code == 404:
                    # Manager does not know us yet (or forgot us): heartbeat now.
                    logger.info(
                        "Manager does not recognise this agent; re-registering",
                        extra={"extra_fields": {"host_id": self.config.host_id}},
                    )
                    self._ready.clear()
                    self._requeue_front(batch)
                    self._wake_heartbeat.set()
                    # Wait for the heartbeat loop to register us before retrying
                    # on the next sender iteration.
                    self.stop_event.wait(timeout=min(2.0, self.config.flush_interval_sec))
                    return False
                if exc.status_code in NON_RETRYABLE_CLIENT_ERRORS:
                    logger.error(
                        "Manager rejected an event batch; dropping it",
                        extra={
                            "extra_fields": {
                                "status_code": exc.status_code,
                                "batch_size": len(batch),
                                "error": str(exc),
                            }
                        },
                    )
                    return True
                if exc.status_code == 401 and attempt >= 2:
                    # Both token refreshes were rejected: wait for a fresh heartbeat.
                    self._ready.clear()
                    self._wake_heartbeat.set()
                backoff = min(SEND_BACKOFF_MAX_SEC, SEND_BACKOFF_BASE_SEC * (2 ** (attempt - 1)))
                logger.warning(
                    "Event batch failed; will retry",
                    extra={
                        "extra_fields": {
                            "attempt": attempt,
                            "status_code": exc.status_code,
                            "backoff_sec": backoff,
                            "error": str(exc),
                        }
                    },
                )
                if self.stop_event.wait(timeout=backoff):
                    self._requeue_front(batch)
                    return False
        self._requeue_front(batch)
        return False

    def _sender_loop(self) -> None:
        batch_size = self.config.batch_size
        flush_interval = self.config.flush_interval_sec
        while not self.stop_event.is_set():
            pending = self.pending_count()
            timeout = 0.0 if pending >= batch_size else flush_interval
            self._wake_sender.wait(timeout=timeout)
            self._wake_sender.clear()
            while not self.stop_event.is_set():
                batch = self._drain(batch_size)
                if not batch:
                    break
                if not self._ready.wait(timeout=min(flush_interval, 1.0)):
                    self._requeue_front(batch)
                    break
                delivered = self._send_batch(batch)
                if not delivered or self.pending_count() == 0:
                    break

    # ------------------------------------------------------------------ lifecycle
    def start(self) -> None:
        """Start background threads (idempotent)."""
        if self._threads:
            return
        self._threads = [
            threading.Thread(target=self._heartbeat_loop, name="heartbeat", daemon=True),
            threading.Thread(target=self._sender_loop, name="sender", daemon=True),
            threading.Thread(target=self._network_loop, name="network", daemon=True),
            threading.Thread(target=self._process_loop, name="process", daemon=True),
            threading.Thread(target=self._fim_loop, name="fim", daemon=True),
            threading.Thread(target=self._honeypot_loop, name="honeypot", daemon=True),
            threading.Thread(target=self._port_scan_loop, name="port-scan", daemon=True),
            threading.Thread(target=self._usb_loop, name="usb", daemon=True),
            threading.Thread(target=self._dlp_loop, name="dlp", daemon=True),
            threading.Thread(target=self._dns_loop, name="dns", daemon=True),
            threading.Thread(target=self._actions_loop, name="actions", daemon=True),
        ]
        for thread in self._threads:
            thread.start()

    def stop(self) -> None:
        """Ask all threads to finish."""
        self.stop_event.set()
        self._wake_sender.set()
        self._wake_heartbeat.set()
        self._wake_actions.set()

    def _flush_remaining(self) -> None:
        """Best-effort delivery of queued events during shutdown."""
        if not self._ready.is_set():
            dropped = self.pending_count()
            if dropped:
                logger.warning(
                    "Discarding unsent events during shutdown (agent not registered)",
                    extra={"extra_fields": {"dropped": dropped}},
                )
            return
        while True:
            batch = self._drain(self.config.batch_size)
            if not batch:
                break
            try:
                self.client.send_events(batch)
            except ApiError as exc:
                logger.warning(
                    "Could not flush events during shutdown",
                    extra={"extra_fields": {"error": str(exc), "batch_size": len(batch)}},
                )
                return

    def run(self) -> None:
        """Run all loops until :meth:`stop` is called or the process is interrupted."""
        self.start()
        try:
            while not self.stop_event.wait(timeout=0.5):
                if not any(thread.is_alive() for thread in self._threads):
                    break
        finally:
            self.stop()
            current = threading.current_thread()
            for thread in self._threads:
                if thread is not current:
                    thread.join(timeout=JOIN_TIMEOUT_SEC)
            self._threads = []
            close_actions = getattr(self._action_executor, "close", None)
            if callable(close_actions):
                close_actions()
            self._flush_remaining()
            if self._owns_client:
                self.client.close()


def _parse_args(argv: list[str] | None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        prog="sentinel-agent", description="Sentinel endpoint agent (EDR telemetry)"
    )
    parser.add_argument("-c", "--config", help="Path to config.yaml or config.json")
    parser.add_argument("--log-level", help="Override log level (DEBUG, INFO, ...)")
    parser.add_argument("--version", action="version", version=f"%(prog)s {__version__}")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    """CLI entry point."""
    args = _parse_args(argv)
    try:
        config = load_config(args.config)
    except (OSError, ValueError) as exc:
        print(f"Configuration error: {exc}", file=sys.stderr)
        return 2
    if args.log_level:
        try:
            config = AgentConfig(**{**config.model_dump(), "log_level": args.log_level})
        except ValueError as exc:
            print(f"Configuration error: {exc}", file=sys.stderr)
            return 2
    configure_logging(config.log_level)
    if not config.api_key:
        logger.error(
            "No agent API key configured (set SENTINEL_AGENT_API_KEY or api_key in config)"
        )
        return 2
    logger.info(
        "Starting Sentinel agent",
        extra={
            "extra_fields": {
                "version": __version__,
                "host_id": config.host_id,
                "manager_url": config.manager_url,
            }
        },
    )
    app = AgentApp(config)

    def _handle_signal(signum: int, _frame: Any) -> None:
        logger.info("Shutdown signal received", extra={"extra_fields": {"signal": signum}})
        app.stop()

    for sig_name in ("SIGINT", "SIGTERM"):
        sig = getattr(signal, sig_name, None)
        if sig is not None:
            try:
                signal.signal(sig, _handle_signal)
            except (ValueError, OSError):  # not in main thread / unsupported platform
                pass
    try:
        app.run()
    except KeyboardInterrupt:
        app.stop()
    return 0


if __name__ == "__main__":  # pragma: no cover
    sys.exit(main())
