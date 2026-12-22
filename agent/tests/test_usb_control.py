"""Tests for sentinel_agent.modules.usb_control."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from typing import Any

import pytest

from sentinel_agent.modules import usb_control


def test_parse_powershell_devices_handles_shapes_and_limits() -> None:
    assert usb_control.parse_powershell_devices("") == []
    assert usb_control.parse_powershell_devices("not json") == []
    assert usb_control.parse_powershell_devices("{}") == []
    single = json.dumps(
        {"DeviceID": "USB\\VID_1234", "Name": "USB Disk", "PNPClass": "DiskDrive", "Status": "OK"}
    )
    assert usb_control.parse_powershell_devices(single) == [
        {
            "device_id": "USB\\VID_1234",
            "name": "USB Disk",
            "device_class": "DiskDrive",
            "status": "OK",
        }
    ]
    rows: list[Any] = [
        "junk",
        {"DeviceID": ""},
        {"DeviceID": "  USB\\A  ", "Name": "", "PNPClass": "USB"},
        {"DeviceID": "USB\\A", "Name": "dup", "Class": "DiskDrive"},
        {"id": 123, "Name": "x" * 400, "PNPClass": None, "Status": None},
    ]
    parsed = usb_control.parse_powershell_devices(json.dumps(rows))
    assert [item["device_id"] for item in parsed] == ["USB\\A", "123"]
    assert parsed[0]["name"] == "USB\\A"
    assert parsed[0]["status"] == "Unknown"
    assert parsed[1]["device_class"] == "Unknown"
    assert len(parsed[1]["name"]) == usb_control.MAX_FIELD_LEN
    many = [{"DeviceID": f"USB\\{i}"} for i in range(usb_control.MAX_DEVICES + 5)]
    assert len(usb_control.parse_powershell_devices(json.dumps(many))) == 100


class FakeCompleted:
    def __init__(self, returncode: int, stdout: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout


def test_list_usb_devices_platform_and_subprocess_branches(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(usb_control.platform, "system", lambda: "Linux")
    assert usb_control.list_usb_devices() == []

    monkeypatch.setattr(usb_control.platform, "system", lambda: "Windows")
    output = json.dumps({"DeviceID": "USB\\1", "Name": "Stick", "PNPClass": "USB"})
    monkeypatch.setattr(usb_control.subprocess, "run", lambda *a, **k: FakeCompleted(0, output))
    assert usb_control.list_usb_devices()[0]["device_id"] == "USB\\1"

    monkeypatch.setattr(usb_control.subprocess, "run", lambda *a, **k: FakeCompleted(1, output))
    assert usb_control.list_usb_devices() == []

    def boom(*args: Any, **kwargs: Any) -> Any:
        raise OSError("no powershell")

    monkeypatch.setattr(usb_control.subprocess, "run", boom)
    assert usb_control.list_usb_devices() == []

    def timeout(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired("powershell", 8)

    monkeypatch.setattr(usb_control.subprocess, "run", timeout)
    assert usb_control.list_usb_devices() == []


def test_usb_monitor_baseline_connect_remove_reconnect_and_reset() -> None:
    monitor = usb_control.UsbDeviceMonitor()
    base = [{"id": "USB\\1", "name": "Existing", "class": "USB"}]
    assert monitor.observe(base) == []
    assert monitor.observe(base) == []
    new = monitor.observe(
        [
            {"device_id": "USB\\1", "name": "Existing"},
            {"device_id": " USB\\2 ", "name": " Stick ", "device_class": "DiskDrive"},
            {"id": ""},
        ]
    )
    assert new == [
        {
            "device_id": "USB\\2",
            "name": "Stick",
            "device_class": "DiskDrive",
            "status": "Unknown",
            "action": "connected",
        }
    ]
    assert monitor.observe([{"device_id": "USB\\1"}]) == []
    reconnected = monitor.observe([{"device_id": "USB\\2"}])
    assert len(reconnected) == 1
    assert reconnected[0]["name"] == "USB\\2"
    assert reconnected[0]["device_class"] == "Unknown"
    monitor.reset()
    assert monitor.observe([{"device_id": "USB\\2"}]) == []


def test_usb_run_disabled_returns_when_stopped() -> None:
    stop = threading.Event()
    stop.set()
    emitted: list[Any] = []
    usb_control.run(
        type("Cfg", (), {"usb_control_enabled": False})(),
        lambda *a: emitted.append(a),
        stop,
    )
    assert emitted == []


def test_usb_run_emits_only_new_devices_and_survives_errors() -> None:
    stop = threading.Event()
    emitted: list[tuple[str, dict[str, Any]]] = []

    def emit(event_type: str, payload: dict[str, Any]) -> None:
        emitted.append((event_type, payload))

    calls = {"n": 0}

    def provider() -> list[dict[str, Any]]:
        calls["n"] += 1
        if calls["n"] == 1:
            return [{"device_id": "USB\\BASE"}]
        if calls["n"] == 2:
            return [{"device_id": "USB\\BASE"}, {"device_id": "USB\\NEW", "name": "Stick"}]
        if calls["n"] == 3:
            raise RuntimeError("wmi down")
        return [{"device_id": "USB\\NEW"}, {"device_id": "USB\\THIRD"}]

    config = type("Cfg", (), {"usb_control_enabled": True, "usb_poll_interval_sec": 0.01})()
    worker = threading.Thread(
        target=usb_control.run, args=(config, emit, stop), kwargs={"provider": provider}
    )
    worker.start()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and len(emitted) < 2:
        time.sleep(0.01)
    stop.set()
    worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert [payload["device_id"] for _, payload in emitted] == ["USB\\NEW", "USB\\THIRD"]
    assert all(event_type == "usb.device" for event_type, _ in emitted)


def test_usb_run_initial_enumeration_failure_is_tolerated() -> None:
    stop = threading.Event()
    emitted: list[Any] = []
    calls = {"n": 0}

    def provider() -> list[dict[str, Any]]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("enumeration failed")
        return [{"device_id": "USB\\X"}]
        # pragma: no cover

    config = type("Cfg", (), {"usb_control_enabled": True, "usb_poll_interval_sec": 0.01})()
    worker = threading.Thread(
        target=usb_control.run,
        args=(config, lambda *a: emitted.append(a), stop),
        kwargs={"provider": provider},
    )
    worker.start()
    deadline = time.monotonic() + 2.0
    while time.monotonic() < deadline and calls["n"] < 3:
        time.sleep(0.01)
    stop.set()
    worker.join(timeout=2.0)
    # The first successful poll after failure becomes the baseline.
    assert emitted == []
