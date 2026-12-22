"""USB / removable-device control: emit ``usb.device`` events on new devices.

The monitor diffs the currently attached device list (USB and removable disks)
against the previously observed set, so only newly connected devices produce
telemetry. Collection is best-effort: on Windows it asks PowerShell for
``Win32_PnPEntity`` USB/disk devices, elsewhere (or when PowerShell is not
available) it yields an empty list and the loop simply stays idle. Tests inject
their own ``provider`` callable.
"""

from __future__ import annotations

import logging
import platform
import subprocess
import threading
from collections.abc import Callable, Iterable
from typing import Any

logger = logging.getLogger(__name__)

MAX_DEVICES = 100
MAX_FIELD_LEN = 256

_WINDOWS_QUERY = (
    "Get-CimInstance Win32_PnPEntity | "
    "Where-Object { $_.PNPClass -in @('USB','DiskDrive','WPD') } | "
    "Select-Object DeviceID,Name,PNPClass,Status | ConvertTo-Json -Compress"
)


def _clean(value: Any, limit: int = MAX_FIELD_LEN) -> str:
    text = str(value or "").strip()
    return text[:limit]


def parse_powershell_devices(raw: str) -> list[dict[str, Any]]:
    """Parse ``ConvertTo-Json`` output (single object or list) into payloads."""
    import json

    text = (raw or "").strip()
    if not text:
        return []
    try:
        data = json.loads(text)
    except (TypeError, ValueError):
        logger.debug("USB device query returned non-JSON output")
        return []
    rows = data if isinstance(data, list) else [data]
    devices: list[dict[str, Any]] = []
    seen: set[str] = set()
    for row in rows:
        if not isinstance(row, dict):
            continue
        device_id = _clean(row.get("DeviceID") or row.get("id"))
        if not device_id or device_id in seen:
            continue
        seen.add(device_id)
        devices.append(
            {
                "device_id": device_id,
                "name": _clean(row.get("Name")) or device_id,
                "device_class": _clean(row.get("PNPClass") or row.get("Class")) or "Unknown",
                "status": _clean(row.get("Status")) or "Unknown",
            }
        )
        if len(devices) >= MAX_DEVICES:
            break
    return devices


def list_usb_devices() -> list[dict[str, Any]]:
    """Best-effort snapshot of attached USB / removable-disk devices."""
    if platform.system().lower() != "windows":
        return []
    try:
        completed = subprocess.run(
            ["powershell", "-NoProfile", "-NonInteractive", "-Command", _WINDOWS_QUERY],
            capture_output=True,
            text=True,
            timeout=8,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        logger.debug("Could not query USB devices through PowerShell")
        return []
    if completed.returncode != 0:
        return []
    return parse_powershell_devices(completed.stdout)


class UsbDeviceMonitor:
    """Track known devices and report newly connected ones."""

    def __init__(self) -> None:
        self._known: set[str] | None = None
        self._lock = threading.Lock()

    def reset(self) -> None:
        """Forget the baseline so the next observation is treated as initial."""
        with self._lock:
            self._known = None

    def observe(self, devices: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
        """Return payloads for devices not present in the previous snapshot."""
        current: dict[str, dict[str, Any]] = {}
        for device in devices:
            device_id = _clean(device.get("device_id") or device.get("id"))
            if not device_id:
                continue
            current[device_id] = {
                "device_id": device_id,
                "name": _clean(device.get("name") or device.get("label")) or device_id,
                "device_class": _clean(device.get("device_class") or device.get("class"))
                or "Unknown",
                "status": _clean(device.get("status")) or "Unknown",
                "action": "connected",
            }
        with self._lock:
            if self._known is None:
                self._known = set(current)
                return []
            previous = self._known
            self._known = set(current)
            new_ids = [device_id for device_id in current if device_id not in previous]
            return [current[device_id] for device_id in new_ids]


def run(
    config: Any,
    emit: Callable[[str, dict[str, Any]], None],
    stop_event: threading.Event,
    *,
    provider: Callable[[], list[dict[str, Any]]] | None = None,
    monitor: UsbDeviceMonitor | None = None,
) -> None:
    """Poll USB devices and emit ``usb.device`` for each newly attached device."""
    if not getattr(config, "usb_control_enabled", False):
        stop_event.wait()
        return
    collect = provider or list_usb_devices
    tracker = monitor or UsbDeviceMonitor()
    interval = float(getattr(config, "usb_poll_interval_sec", 3.0))
    # Establish the baseline immediately so devices already present at agent
    # start do not raise alerts; only later connections are reported.
    try:
        tracker.observe(collect())
    except Exception:
        logger.exception("Initial USB device enumeration failed")
    while not stop_event.wait(interval):
        try:
            devices = collect()
        except Exception:
            logger.exception("USB device enumeration failed")
            continue
        for payload in tracker.observe(devices):
            logger.warning(
                "USB device connected",
                extra={
                    "extra_fields": {
                        "device_id": payload["device_id"],
                        "device_class": payload["device_class"],
                    }
                },
            )
            emit("usb.device", payload)
