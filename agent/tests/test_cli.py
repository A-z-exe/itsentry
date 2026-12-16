"""Tests for the sentinel_agent CLI entry point."""

from __future__ import annotations

import signal
from pathlib import Path
from typing import Any

import pytest

from sentinel_agent import __version__
from sentinel_agent import main as main_module
from sentinel_agent.config import ENV_OVERRIDES


@pytest.fixture(autouse=True)
def _clean_env(monkeypatch: pytest.MonkeyPatch) -> None:
    for name in ENV_OVERRIDES:
        monkeypatch.delenv(name, raising=False)


class FakeApp:
    instances: list["FakeApp"] = []
    run_error: BaseException | None = None

    def __init__(self, config: Any) -> None:
        self.config = config
        self.started = False
        self.stopped = 0
        FakeApp.instances.append(self)

    def run(self) -> None:
        self.started = True
        if FakeApp.run_error is not None:
            raise FakeApp.run_error

    def stop(self) -> None:
        self.stopped += 1


@pytest.fixture
def fake_app(monkeypatch: pytest.MonkeyPatch) -> type[FakeApp]:
    FakeApp.instances = []
    FakeApp.run_error = None
    monkeypatch.setattr(main_module, "AgentApp", FakeApp)
    return FakeApp


def write_config(tmp_path: Path, text: str) -> Path:
    path = tmp_path / "config.yaml"
    path.write_text(text, encoding="utf-8")
    return path


def test_version_flag(capsys: pytest.CaptureFixture[str]) -> None:
    with pytest.raises(SystemExit) as excinfo:
        main_module.main(["--version"])
    assert excinfo.value.code == 0
    assert __version__ in capsys.readouterr().out


def test_missing_config_file_returns_2(tmp_path: Path, capsys) -> None:
    assert main_module.main(["-c", str(tmp_path / "absent.yaml")]) == 2
    assert "Configuration error" in capsys.readouterr().err


def test_invalid_config_file_returns_2(tmp_path: Path, capsys) -> None:
    path = tmp_path / "bad.yaml"
    path.write_text("- just\n- a list\n", encoding="utf-8")
    assert main_module.main(["-c", str(path)]) == 2
    assert "Configuration error" in capsys.readouterr().err


def test_missing_api_key_returns_2(tmp_path: Path, capsys, fake_app: type[FakeApp]) -> None:
    path = write_config(tmp_path, "manager_url: http://mgr.test\nhost_id: PC-1\n")
    assert main_module.main(["-c", str(path)]) == 2
    captured = capsys.readouterr()
    assert "No agent API key configured" in captured.out + captured.err
    assert fake_app.instances == []


def test_invalid_log_level_override_returns_2(
    tmp_path: Path, capsys, fake_app: type[FakeApp]
) -> None:
    path = write_config(tmp_path, "api_key: k\nhost_id: PC-1\n")
    assert main_module.main(["-c", str(path), "--log-level", "LOUD"]) == 2
    assert "Configuration error" in capsys.readouterr().err
    assert fake_app.instances == []


def test_successful_run_registers_signal_handlers(
    tmp_path: Path, capsys, fake_app: type[FakeApp], monkeypatch: pytest.MonkeyPatch
) -> None:
    handlers: dict[int, Any] = {}
    monkeypatch.setattr(main_module.signal, "signal", lambda sig, fn: handlers.setdefault(sig, fn))
    path = write_config(tmp_path, "api_key: k\nhost_id: PC-1\nlog_level: INFO\n")
    assert main_module.main(["-c", str(path), "--log-level", "debug"]) == 0
    assert len(fake_app.instances) == 1
    app = fake_app.instances[0]
    assert app.started is True
    assert app.config.log_level == "DEBUG"
    assert app.config.host_id == "PC-1"
    assert set(handlers) == {signal.SIGINT, signal.SIGTERM}
    handlers[signal.SIGINT](signal.SIGINT, None)
    assert app.stopped == 1
    out = capsys.readouterr().out
    assert "Starting Sentinel agent" in out
    assert "Shutdown signal received" in out


def test_signal_registration_failure_is_ignored(
    tmp_path: Path, fake_app: type[FakeApp], monkeypatch: pytest.MonkeyPatch
) -> None:
    def refuse(sig: int, fn: Any) -> None:
        raise ValueError("not main thread")

    monkeypatch.setattr(main_module.signal, "signal", refuse)
    path = write_config(tmp_path, "api_key: k\nhost_id: PC-1\n")
    assert main_module.main(["-c", str(path)]) == 0
    assert fake_app.instances[0].started is True


def test_keyboard_interrupt_stops_cleanly(
    tmp_path: Path, fake_app: type[FakeApp], monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(main_module.signal, "signal", lambda sig, fn: None)
    fake_app.run_error = KeyboardInterrupt()
    path = write_config(tmp_path, "api_key: k\nhost_id: PC-1\n")
    assert main_module.main(["-c", str(path)]) == 0
    assert fake_app.instances[0].stopped == 1


def test_parse_args_defaults() -> None:
    args = main_module._parse_args([])
    assert args.config is None
    assert args.log_level is None
