"""Tests for sentinel_agent.modules.actions (Phase 4 remote response)."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import threading
import time
from pathlib import Path
from typing import Any

import psutil
import pytest

from sentinel_agent.config import AgentConfig
from sentinel_agent.modules import actions
from sentinel_agent.modules.actions import ActionError, ActionExecutor


def make_config(**overrides: Any) -> AgentConfig:
    base: dict[str, Any] = {
        "manager_url": "http://127.0.0.1:8000",
        "api_key": "k",
        "host_id": "PC-1",
    }
    base.update(overrides)
    return AgentConfig(**base)


class FakeProcess:
    def __init__(self, name: str = "evil.exe", *, timeout_first: bool = False) -> None:
        self._name = name
        self.terminated = False
        self.killed = False
        self.waits = 0
        self._timeout_first = timeout_first

    def name(self) -> str:
        return self._name

    def terminate(self) -> None:
        self.terminated = True

    def kill(self) -> None:
        self.killed = True

    def wait(self, timeout: float | None = None) -> int:
        del timeout
        self.waits += 1
        if self._timeout_first and self.waits == 1:
            raise psutil.TimeoutExpired(0.01)
        return 0


# --------------------------------------------------------------------- kill_process
def test_kill_process_dry_run_does_not_touch_process() -> None:
    calls: list[int] = []

    def factory(pid: int) -> Any:
        calls.append(pid)
        return FakeProcess()

    result = actions.kill_process(
        {"pid": 1234, "name": "Evil.exe"}, make_config(), dry_run=True, proc_factory=factory
    )
    assert result["terminated"] is False
    assert result["would_terminate"] is True
    assert result["pid"] == 1234
    assert result["name"] == "evil.exe"
    assert calls == []


def test_kill_process_terminates_matching_process() -> None:
    proc = FakeProcess("evil.exe")
    result = actions.kill_process(
        {"pid": 4321, "name": "evil.exe"},
        make_config(),
        dry_run=False,
        proc_factory=lambda pid: proc,
    )
    assert result == {"pid": 4321, "name": "evil.exe", "terminated": True, "dry_run": False}
    assert proc.terminated is True
    assert proc.killed is False


def test_kill_process_accepts_name_with_exe_suffix() -> None:
    proc = FakeProcess("evil.exe")
    result = actions.kill_process(
        {"pid": 4321, "name": "evil"}, make_config(), dry_run=False, proc_factory=lambda pid: proc
    )
    assert result["terminated"] is True


def test_kill_process_escalates_to_kill_on_timeout() -> None:
    proc = FakeProcess("evil.exe", timeout_first=True)
    result = actions.kill_process(
        {"pid": 4321}, make_config(), dry_run=False, proc_factory=lambda pid: proc
    )
    assert result["terminated"] is True
    assert proc.killed is True
    assert proc.waits == 2


@pytest.mark.parametrize("pid", [True, "123", 3, 0, -5, None, 1.5])
def test_kill_process_rejects_invalid_pid(pid: Any) -> None:
    with pytest.raises(ActionError):
        actions.kill_process({"pid": pid}, make_config(), dry_run=True)


def test_kill_process_refuses_own_pid() -> None:
    with pytest.raises(ActionError, match="own process"):
        actions.kill_process(
            {"pid": os.getpid()}, make_config(), dry_run=False, proc_factory=lambda pid: None
        )


def test_kill_process_missing_process_and_inspection_error() -> None:
    def missing(pid: int) -> Any:
        raise psutil.NoSuchProcess(pid)

    with pytest.raises(ActionError, match="not found"):
        actions.kill_process({"pid": 99}, make_config(), dry_run=False, proc_factory=missing)

    def denied(pid: int) -> Any:
        raise psutil.AccessDenied(pid)

    with pytest.raises(ActionError, match="cannot inspect"):
        actions.kill_process({"pid": 99}, make_config(), dry_run=False, proc_factory=denied)


def test_kill_process_name_mismatch_and_gone_during_terminate() -> None:
    with pytest.raises(ActionError, match="mismatch"):
        actions.kill_process(
            {"pid": 10, "name": "good.exe"},
            make_config(),
            dry_run=False,
            proc_factory=lambda pid: FakeProcess("evil.exe"),
        )

    class GoneProcess(FakeProcess):
        def terminate(self) -> None:
            raise psutil.NoSuchProcess(10)

    result = actions.kill_process(
        {"pid": 10, "name": "evil.exe"},
        make_config(),
        dry_run=False,
        proc_factory=lambda pid: GoneProcess("evil.exe"),
    )
    assert result["terminated"] is True

    class DeniedProcess(FakeProcess):
        def terminate(self) -> None:
            raise psutil.AccessDenied(10)

    with pytest.raises(ActionError, match="could not terminate"):
        actions.kill_process(
            {"pid": 10, "name": "evil.exe"},
            make_config(),
            dry_run=False,
            proc_factory=lambda pid: DeniedProcess("evil.exe"),
        )


# ------------------------------------------------------------------ quarantine_file
def test_quarantine_and_restore_round_trip(tmp_path: Path) -> None:
    quarantine = tmp_path / "quarantine"
    target = tmp_path / "dropper.exe"
    target.write_bytes(b"malware-bytes")
    digest = hashlib.sha256(b"malware-bytes").hexdigest()
    config = make_config(quarantine_dir=str(quarantine))

    result = actions.quarantine_file(
        {"path": str(target), "reason": "suspicious"}, config, dry_run=False
    )
    assert result["quarantined"] is True
    assert result["sha256"] == digest
    assert result["size"] == 13
    assert result["reason"] == "suspicious"
    assert not target.exists()
    qid = result["quarantine_id"]
    meta = json.loads((quarantine / f"{qid}.json").read_text(encoding="utf-8"))
    assert meta["original_path"] == str(target)
    assert meta["sha256"] == digest
    assert meta["quarantined_at"].endswith("+00:00")

    restored = actions.restore_file({"quarantine_id": qid}, config, dry_run=True)
    assert restored["dry_run"] is True and restored["restored"] is False
    assert not target.exists()

    restored = actions.restore_file({"quarantine_id": qid}, config, dry_run=False)
    assert restored["restored"] is True
    assert restored["sha256"] == digest
    assert target.read_bytes() == b"malware-bytes"
    assert not (quarantine / f"{qid}.bin").exists()
    assert not (quarantine / f"{qid}.json").exists()


def test_quarantine_dry_run_reports_metadata(tmp_path: Path) -> None:
    target = tmp_path / "sample.bin"
    target.write_bytes(b"abc")
    result = actions.quarantine_file(
        {"path": str(target)}, make_config(quarantine_dir=str(tmp_path / "q")), dry_run=True
    )
    assert result["dry_run"] is True
    assert result["quarantined"] is False
    assert result["would_quarantine"] is True
    assert result["sha256"] == hashlib.sha256(b"abc").hexdigest()
    assert target.exists()


@pytest.mark.parametrize("path", [None, "", "  ", "relative/file.bin", 123])
def test_quarantine_rejects_bad_paths(tmp_path: Path, path: Any) -> None:
    with pytest.raises(ActionError):
        actions.quarantine_file(
            {"path": path}, make_config(quarantine_dir=str(tmp_path)), dry_run=False
        )


def test_quarantine_rejects_nul_directory_and_already_quarantined_file(tmp_path: Path) -> None:
    config = make_config(quarantine_dir=str(tmp_path))
    with pytest.raises(ActionError, match="valid path"):
        actions.quarantine_file({"path": "C:/x\x00y"}, config, dry_run=True)
    with pytest.raises(ActionError, match="regular file"):
        actions.quarantine_file({"path": str(tmp_path)}, config, dry_run=True)
    existing = tmp_path / "inner.bin"
    existing.write_bytes(b"x")
    with pytest.raises(ActionError, match="already inside"):
        actions.quarantine_file({"path": str(existing)}, config, dry_run=True)
    missing = tmp_path / "missing.bin"
    with pytest.raises(ActionError, match="regular file"):
        actions.quarantine_file({"path": str(missing)}, config, dry_run=True)


def test_quarantine_rejects_oversized_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "big.bin"
    target.write_bytes(b"0123456789")
    monkeypatch.setattr(actions, "MAX_QUARANTINE_FILE_BYTES", 5)
    with pytest.raises(ActionError, match="too large"):
        actions.quarantine_file(
            {"path": str(target)}, make_config(quarantine_dir=str(tmp_path / "q")), dry_run=False
        )


def test_quarantine_move_failure_cleans_up(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    target = tmp_path / "file.bin"
    target.write_bytes(b"data")

    def boom(src: str, dst: str) -> None:
        raise OSError("disk full")

    monkeypatch.setattr(actions.shutil, "move", boom)
    with pytest.raises(ActionError, match="quarantine failed"):
        actions.quarantine_file(
            {"path": str(target)}, make_config(quarantine_dir=str(tmp_path / "q")), dry_run=False
        )
    assert target.exists()


def test_restore_validation_errors(tmp_path: Path) -> None:
    config = make_config(quarantine_dir=str(tmp_path / "q"))
    with pytest.raises(ActionError, match="invalid quarantine_id"):
        actions.restore_file({"quarantine_id": "../evil"}, config, dry_run=False)
    with pytest.raises(ActionError, match="invalid quarantine_id"):
        actions.restore_file({}, config, dry_run=False)
    with pytest.raises(ActionError, match="not found"):
        actions.restore_file({"quarantine_id": "q_missing"}, config, dry_run=False)

    root = tmp_path / "q"
    root.mkdir(parents=True, exist_ok=True)
    (root / "q_badjson.json").write_text("{not json", encoding="utf-8")
    with pytest.raises(ActionError, match="invalid quarantine metadata"):
        actions.restore_file({"quarantine_id": "q_badjson"}, config, dry_run=False)

    (root / "q_notdict.json").write_text("[]", encoding="utf-8")
    with pytest.raises(ActionError, match="invalid quarantine metadata"):
        actions.restore_file({"quarantine_id": "q_notdict"}, config, dry_run=False)

    (root / "q_fields.json").write_text(json.dumps({"sha256": "abc"}), encoding="utf-8")
    with pytest.raises(ActionError, match="invalid quarantine metadata"):
        actions.restore_file({"quarantine_id": "q_fields"}, config, dry_run=False)

    (root / "q_nopayload.json").write_text(
        json.dumps({"original_path": str(tmp_path / "x"), "sha256": "abc"}), encoding="utf-8"
    )
    with pytest.raises(ActionError, match="payload is missing"):
        actions.restore_file({"quarantine_id": "q_nopayload"}, config, dry_run=False)

    target = tmp_path / "restored.bin"
    (root / "q_tampered.bin").write_bytes(b"tampered")
    (root / "q_tampered.json").write_text(
        json.dumps({"original_path": str(target), "sha256": "0" * 64}), encoding="utf-8"
    )
    with pytest.raises(ActionError, match="integrity"):
        actions.restore_file({"quarantine_id": "q_tampered"}, config, dry_run=False)

    target.write_bytes(b"already here")
    (root / "q_exists.bin").write_bytes(b"payload")
    (root / "q_exists.json").write_text(
        json.dumps(
            {"original_path": str(target), "sha256": hashlib.sha256(b"payload").hexdigest()}
        ),
        encoding="utf-8",
    )
    with pytest.raises(ActionError, match="already exists"):
        actions.restore_file({"quarantine_id": "q_exists"}, config, dry_run=False)
    assert target.read_bytes() == b"already here"


def test_default_quarantine_root_and_config_quarantine(tmp_path: Path) -> None:
    assert actions.quarantine_root(make_config()).name == "sentinel_quarantine"
    configured = make_config(quarantine_dir=str(tmp_path))
    assert actions.quarantine_root(configured) == tmp_path


# ---------------------------------------------------------------------- screen_capture
class FakeImage:
    def __init__(self, width: int = 800, height: int = 600, mode: str = "RGB") -> None:
        self.width = width
        self.height = height
        self.mode = mode
        self.saved: list[tuple[str, dict[str, Any]]] = []
        self.converted = False

    def resize(self, size: tuple[int, int]) -> FakeImage:
        self.width, self.height = size
        return self

    def convert(self, mode: str) -> FakeImage:
        self.converted = True
        self.mode = mode
        return self

    def save(self, buffer: Any, format: str, **kwargs: Any) -> None:  # noqa: A002
        self.saved.append((format, kwargs))
        buffer.write(f"{format}:{self.width}x{self.height}".encode())


def test_screen_capture_dry_run() -> None:
    result = actions.screen_capture(
        {"format": "jpeg", "monitor": 1, "max_width": 640},
        make_config(),
        dry_run=True,
    )
    assert result == {
        "dry_run": True,
        "format": "jpeg",
        "monitor": 1,
        "would_capture": True,
        "captured": False,
    }


@pytest.mark.parametrize(
    ("params", "fragment"),
    [
        ({"format": "gif"}, "format"),
        ({"monitor": -1}, "monitor"),
        ({"monitor": 9}, "monitor"),
        ({"monitor": True}, "monitor"),
        ({"max_width": 8}, "max_width"),
        ({"max_width": 9000}, "max_width"),
        ({"max_width": "640"}, "max_width"),
    ],
)
def test_screen_capture_validates_params(params: dict[str, Any], fragment: str) -> None:
    with pytest.raises(ActionError, match=fragment):
        actions.screen_capture(params, make_config(), dry_run=True)


def test_screen_capture_success_and_resize() -> None:
    image = FakeImage(1000, 500)
    result = actions.screen_capture(
        {"format": "jpeg", "max_width": 500}, make_config(), dry_run=False, grab=lambda **k: image
    )
    assert result["format"] == "jpeg"
    assert result["width"] == 500
    assert result["height"] == 250
    raw = base64.b64decode(result["image_base64"])
    assert raw == b"JPEG:500x250"
    assert image.saved == [("JPEG", {"quality": 80})]


def test_screen_capture_png_and_grab_without_kwargs_and_convert_mode() -> None:
    image = FakeImage(320, 200, mode="RGBA")

    def grab() -> FakeImage:
        return image

    result = actions.screen_capture({"format": "jpeg"}, make_config(), dry_run=False, grab=grab)
    assert result["bytes"] == len(b"JPEG:320x200")
    assert image.converted is True
    assert image.mode == "RGB"
    assert image.saved == [("JPEG", {"quality": 80})]


def test_screen_capture_reports_unsupported_and_errors(monkeypatch: pytest.MonkeyPatch) -> None:
    def no_pil() -> Any:
        raise ActionError("screen capture unsupported: Pillow (PIL) is not available")

    monkeypatch.setattr(actions, "_load_screen_grab", no_pil)
    with pytest.raises(ActionError, match="unsupported"):
        actions.screen_capture({}, make_config(), dry_run=False)

    def boom(**kwargs: Any) -> Any:
        raise RuntimeError("no display")

    with pytest.raises(ActionError, match="screen capture failed"):
        actions.screen_capture({}, make_config(), dry_run=False, grab=boom)

    class BadSaveImage(FakeImage):
        def save(self, buffer: Any, format: str, **kwargs: Any) -> None:  # noqa: A002
            raise OSError("codec missing")

    with pytest.raises(ActionError, match="encoding failed"):
        actions.screen_capture({}, make_config(), dry_run=False, grab=lambda **k: BadSaveImage())

    monkeypatch.setattr(actions, "MAX_SCREENSHOT_BYTES", 1)
    with pytest.raises(ActionError, match="transport size limit"):
        actions.screen_capture(
            {"format": "png"}, make_config(), dry_run=False, grab=lambda **k: FakeImage()
        )


# --------------------------------------------------------------------- network rules
class FakeCompleted:
    def __init__(self, returncode: int = 0, stderr: str = "") -> None:
        self.returncode = returncode
        self.stderr = stderr


def test_network_isolate_dry_run() -> None:
    result = actions.network_isolate(
        {"allow_manager": True}, make_config(), dry_run=True, platform_name="win32"
    )
    assert result["would_isolate"] is True
    assert result["isolated"] is False
    assert result["allow_manager"] is True


def test_network_isolate_requires_opt_in_and_windows() -> None:
    with pytest.raises(ActionError, match="disabled"):
        actions.network_isolate(
            {}, make_config(allow_network_isolation=False), dry_run=False, platform_name="win32"
        )
    with pytest.raises(ActionError, match="only supported on Windows"):
        actions.network_isolate(
            {}, make_config(allow_network_isolation=True), dry_run=False, platform_name="linux"
        )


def test_network_isolate_applies_block_rules() -> None:
    calls: list[list[str]] = []

    def runner(args: list[str], timeout: float = 20.0) -> FakeCompleted:
        calls.append(list(args))
        return FakeCompleted(0)

    config = make_config(allow_network_isolation=True, isolation_max_sec=42)
    result = actions.network_isolate(
        {}, config, dry_run=False, platform_name="win32", runner=runner
    )
    assert result["isolated"] is True
    assert result["auto_restore_sec"] == 42.0
    assert result["rule"] == actions.ISOLATE_BLOCK_RULE
    assert result["manager_ip"] is None
    add = calls[-1]
    assert add[:5] == ["netsh", "advfirewall", "firewall", "add", "rule"]
    assert "remoteip=any" in add
    assert "dir=out" in add and "action=block" in add
    # stale rules are always removed first
    assert sum(1 for call in calls if "delete" in call) == 2


def test_network_isolate_allow_manager_complement_ranges() -> None:
    calls: list[list[str]] = []

    def runner(args: list[str], timeout: float = 20.0) -> FakeCompleted:
        calls.append(list(args))
        return FakeCompleted(0)

    config = make_config(allow_network_isolation=True)
    result = actions.network_isolate(
        {"allow_manager": True},
        config,
        dry_run=False,
        platform_name="win32",
        runner=runner,
        manager_ip="10.0.0.5",
    )
    assert result["manager_ip"] == "10.0.0.5"
    remoteip = [arg for arg in calls[-1] if arg.startswith("remoteip=")][0]
    assert "0.0.0.0-10.0.0.4" in remoteip
    assert "10.0.0.6-255.255.255.255" in remoteip
    assert actions._complement_remoteip(actions.ipaddress.IPv4Address("0.0.0.0")) == (
        "0.0.0.1-255.255.255.255"
    )
    assert actions._complement_remoteip(actions.ipaddress.IPv4Address("255.255.255.255")) == (
        "0.0.0.0-255.255.255.254"
    )


def test_network_isolate_manager_address_resolution(monkeypatch: pytest.MonkeyPatch) -> None:
    def runner(args: list[str], timeout: float = 20.0) -> FakeCompleted:
        return FakeCompleted(0)

    config = make_config(allow_network_isolation=True, manager_url="https://mgr.example.test:8443")

    def fake_getaddrinfo(host: str, port: Any, family: int) -> list[Any]:
        assert host == "mgr.example.test"
        return [(2, 1, 6, "", ("192.168.1.20", 0))]

    monkeypatch.setattr(actions.socket, "getaddrinfo", fake_getaddrinfo)
    assert actions._manager_ipv4(config) == "192.168.1.20"
    result = actions.network_isolate(
        {"allow_manager": True}, config, dry_run=False, platform_name="win32", runner=runner
    )
    assert result["manager_ip"] == "192.168.1.20"

    def broken_getaddrinfo(*args: Any) -> list[Any]:
        raise OSError("dns down")

    monkeypatch.setattr(actions.socket, "getaddrinfo", broken_getaddrinfo)
    assert actions._manager_ipv4(config) is None
    with pytest.raises(ActionError, match="cannot resolve"):
        actions.network_isolate(
            {"allow_manager": True},
            config,
            dry_run=False,
            platform_name="win32",
            runner=runner,
        )
    no_url = make_config().model_copy(update={"manager_url": ""})
    assert actions._manager_ipv4(no_url) is None


def test_network_isolate_failure_paths() -> None:
    config = make_config(allow_network_isolation=True)
    with pytest.raises(ActionError, match="exit 5"):
        actions.network_isolate(
            {},
            config,
            dry_run=False,
            platform_name="win32",
            runner=lambda args, timeout=20.0: FakeCompleted(5, "denied"),
        )

    def os_error_runner(args: list[str], timeout: float = 20.0) -> FakeCompleted:
        raise OSError("netsh missing")

    with pytest.raises(ActionError, match="command failed"):
        actions.network_isolate(
            {}, config, dry_run=False, platform_name="win32", runner=os_error_runner
        )


def test_network_restore_dry_run_and_real() -> None:
    calls: list[list[str]] = []

    def runner(args: list[str], timeout: float = 20.0) -> FakeCompleted:
        calls.append(list(args))
        return FakeCompleted(0)

    config = make_config()
    assert actions.network_restore({}, config, dry_run=True, platform_name="win32")["would_restore"]
    assert calls == []
    result = actions.network_restore(
        {}, config, dry_run=False, platform_name="win32", runner=runner
    )
    assert result["restored"] is True
    assert len(calls) == 2
    assert all("delete" in call for call in calls)
    with pytest.raises(ActionError, match="only supported on Windows"):
        actions.network_restore({}, config, dry_run=False, platform_name="linux", runner=runner)


# ----------------------------------------------------------------------- executor
def test_executor_requires_enabled_and_supported_kind() -> None:
    executor = ActionExecutor(make_config(remote_actions_enabled=False))
    outcome = executor.execute({"id": "act_1", "kind": "kill_process", "params": {"pid": 100}})
    assert outcome["status"] == "failed"
    assert "disabled" in outcome["error"]
    executor = ActionExecutor(make_config(remote_actions_enabled=True))
    outcome = executor.execute({"id": "act_2", "kind": "format_disk", "params": {}})
    assert outcome["status"] == "failed"
    assert "unsupported action kind" in outcome["error"]
    assert outcome["result"] == {}


def test_executor_runs_dry_run_actions_end_to_end(tmp_path: Path) -> None:
    target = tmp_path / "sample.bin"
    target.write_bytes(b"hello")
    config = make_config(
        remote_actions_enabled=True,
        dry_run_actions=True,
        quarantine_dir=str(tmp_path / "q"),
    )
    executor = ActionExecutor(config, platform_name="win32")
    kill = executor.execute({"kind": "kill_process", "params": {"pid": 200}})
    assert kill["status"] == "completed"
    assert kill["result"]["dry_run"] is True
    quarantine = executor.execute({"kind": "quarantine_file", "params": {"path": str(target)}})
    assert quarantine["status"] == "completed"
    assert quarantine["result"]["would_quarantine"] is True
    capture = executor.execute({"kind": "screen_capture", "params": {}})
    assert capture["status"] == "completed"
    assert capture["result"]["would_capture"] is True
    isolate = executor.execute({"kind": "network_isolate", "params": {}})
    assert isolate["status"] == "completed"
    assert isolate["result"]["would_isolate"] is True
    restore = executor.execute({"kind": "network_restore", "params": {}})
    assert restore["status"] == "completed"
    assert restore["result"]["would_restore"] is True
    restore_file = executor.execute({"kind": "restore_file", "params": {"quarantine_id": "q_1"}})
    assert restore_file["status"] == "completed"
    assert restore_file["result"]["restored"] is False
    executor.close()


def test_executor_runs_real_kill_and_handles_bad_params() -> None:
    proc = FakeProcess("evil.exe")
    config = make_config(remote_actions_enabled=True)
    executor = ActionExecutor(config, proc_factory=lambda pid: proc)
    outcome = executor.execute({"kind": "kill_process", "params": {"pid": 777, "name": "evil.exe"}})
    assert outcome["status"] == "completed"
    assert outcome["error"] is None
    assert proc.terminated is True
    outcome = executor.execute({"kind": "kill_process", "params": "not-a-mapping"})
    assert outcome["status"] == "failed"
    assert outcome["error"]
    outcome = executor.execute({"kind": "kill_process", "params": {"pid": 1}})
    assert outcome["status"] == "failed"
    executor.close()


def test_executor_unexpected_exception_is_contained(monkeypatch: pytest.MonkeyPatch) -> None:
    # Monkeypatch platform to win32 so network_restore proceeds to the runner
    monkeypatch.setattr("sentinel_agent.modules.actions.sys.platform", "win32")

    config = make_config(remote_actions_enabled=True)
    executor = ActionExecutor(config)

    def broken_runner(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("surprise")

    executor._runner = broken_runner
    outcome = executor.execute({"kind": "network_restore", "params": {}})
    assert outcome["status"] == "failed"
    assert outcome["error"] == "unexpected error: RuntimeError"
    assert outcome["result"] == {}


def test_executor_network_isolate_arms_and_auto_restores() -> None:
    calls: list[list[str]] = []
    lock = threading.Lock()

    def runner(args: list[str], timeout: float = 20.0) -> FakeCompleted:
        with lock:
            calls.append(list(args))
        return FakeCompleted(0)

    config = make_config(
        remote_actions_enabled=True, allow_network_isolation=True, isolation_max_sec=0.05
    )
    executor = ActionExecutor(config, platform_name="win32", runner=runner)
    outcome = executor.execute({"kind": "network_isolate", "params": {}})
    assert outcome["status"] == "completed"
    deadline = time.monotonic() + 5.0
    while time.monotonic() < deadline:
        with lock:
            deletes = [call for call in calls if "delete" in call]
        if len(deletes) >= 4:  # 2 pre-clean + 2 auto-restore
            break
        time.sleep(0.01)
    with lock:
        assert len([call for call in calls if "delete" in call]) >= 4
    assert executor._isolation_timer is None


def test_executor_network_restore_cancels_auto_restore_timer() -> None:
    calls: list[list[str]] = []

    def runner(args: list[str], timeout: float = 20.0) -> FakeCompleted:
        calls.append(list(args))
        return FakeCompleted(0)

    config = make_config(
        remote_actions_enabled=True, allow_network_isolation=True, isolation_max_sec=30.0
    )
    executor = ActionExecutor(config, platform_name="win32", runner=runner)
    assert executor.execute({"kind": "network_isolate", "params": {}})["status"] == "completed"
    assert executor._isolation_timer is not None
    assert executor.execute({"kind": "network_restore", "params": {}})["status"] == "completed"
    assert executor._isolation_timer is None
    executor.close()


def test_auto_restore_failure_is_logged(monkeypatch: pytest.MonkeyPatch) -> None:
    config = make_config(
        remote_actions_enabled=True, allow_network_isolation=True, isolation_max_sec=0.01
    )
    executor = ActionExecutor(config, platform_name="win32")
    logged: list[tuple[str, Any]] = []

    def failing_restore(*args: Any, **kwargs: Any) -> dict[str, Any]:
        raise ActionError("could not restore")

    monkeypatch.setattr(actions, "network_restore", failing_restore)
    monkeypatch.setattr(
        actions.logger,
        "error",
        lambda message, **kwargs: logged.append((message, kwargs)),
    )
    executor._auto_restore()
    assert logged and logged[0][0] == "Automatic network restore failed"
    assert "could not restore" in logged[0][1]["extra"]["extra_fields"]["error"]
