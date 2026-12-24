"""Tests for sentinel_agent.modules.process_monitor."""

from __future__ import annotations

import threading
from types import SimpleNamespace
from typing import Any

from sentinel_agent.modules import process_monitor as pm


def proc(info: Any) -> Any:
    return SimpleNamespace(info=info)


def test_risk_score_flags_watchlisted_name() -> None:
    assert pm.risk_score("powershell.exe", "") == 3
    # Use platform-appropriate path for Windows PowerShell
    import os

    windows_power = os.path.join(
        "Windows", "System32", "WindowsPowerShell", "v1.0", "PowerShell.EXE"
    )
    assert pm.risk_score(windows_power) == 3


def test_risk_score_ignores_benign_processes() -> None:
    import os

    windows_notes = os.path.join("notes.txt")
    assert pm.risk_score("notepad.exe", f"notepad.exe {windows_notes}") == 0
    assert pm.risk_score("", "") == 0


def test_risk_score_adds_cmdline_indicators_and_interpreter_bonus() -> None:
    assert pm.risk_score("powershell.exe", "powershell -enc SQBFAFgA") == 5
    # Interpreter bonus is not applied to non-interpreter binaries.
    assert pm.risk_score("evil.exe", "evil -enc") == 1
    cmd = "cmd /c bitsadmin /transfer x http://a/b & certutil -urlcache -f"
    assert pm.risk_score("cmd.exe", cmd) == 3  # bitsadmin + -urlcache + interpreter bonus


def test_risk_score_is_capped() -> None:
    everything = " ".join(pm.SUSPICIOUS_CMDLINE_INDICATORS)
    assert pm.risk_score("powershell.exe", everything) <= 10
    long_cmd = " ".join(["iex("] * 50)
    assert pm.risk_score("unknown.exe", long_cmd) <= 10


def test_risk_score_respects_custom_watchlist() -> None:
    assert pm.risk_score("evil.exe", "", suspicious_processes=["EVIL.EXE"]) == 3
    assert pm.risk_score("evil.exe", "", suspicious_processes=["other.exe"]) == 0
    assert pm.risk_score("powershell.exe", "", suspicious_processes=["other.exe"]) == 0


def test_cmdline_text_conversions() -> None:
    assert pm._cmdline_text(["powershell", "-enc", None, 5]) == "powershell -enc 5"
    assert pm._cmdline_text(None) == ""
    assert pm._cmdline_text("raw string") == "raw string"


def test_collect_processes_returns_snapshot_and_suspicious() -> None:
    processes = [
        proc({"pid": 1, "name": "explorer.exe", "username": "ali", "cmdline": None}),
        proc(
            {
                "pid": 2,
                "name": "powershell.exe",
                "username": "u",
                "cmdline": ["powershell", "-enc", "x"],
            }
        ),
        proc(
            {
                "pid": 3,
                "name": "cmd.exe",
                "username": None,
                "cmdline": "cmd /c bitsadmin downloadfile http://a/b",
            }
        ),
        proc({"pid": 4, "name": "notepad.exe", "username": "u", "cmdline": "notepad a.txt"}),
        proc("broken-info"),
    ]
    snapshot, flagged = pm.collect_processes(process_iter=lambda attrs: processes)
    assert snapshot["total"] == 4
    assert snapshot["suspicious_count"] == 2
    assert snapshot["top_risk"][0] == {"pid": 2, "name": "powershell.exe", "risk_score": 5}
    assert snapshot["top_risk"][1] == {"pid": 3, "name": "cmd.exe", "risk_score": 3}
    assert [item["pid"] for item in flagged] == [2, 3]
    ps = flagged[0]
    assert ps["cmdline"] == "powershell -enc x"
    assert ps["username"] == "u"
    assert ps["risk_score"] == 5
    assert flagged[1]["username"] is None


def test_collect_processes_truncates_long_cmdlines() -> None:
    long_cmd = "x" * (pm.MAX_CMDLINE_CHARS + 100)
    processes = [proc({"pid": 9, "name": "evil.exe", "username": "u", "cmdline": long_cmd})]
    _, flagged = pm.collect_processes(
        suspicious_processes=["evil.exe"], process_iter=lambda attrs: processes
    )
    assert len(flagged[0]["cmdline"]) == pm.MAX_CMDLINE_CHARS


def test_collect_processes_keeps_partial_results_on_error() -> None:
    def broken_iter(attrs: list[str]):
        yield proc({"pid": 1, "name": "powershell.exe", "cmdline": ""})
        raise RuntimeError("enumeration failed")

    snapshot, flagged = pm.collect_processes(process_iter=broken_iter)
    assert snapshot["total"] == 1
    assert len(flagged) == 1


def test_collect_processes_uses_default_psutil_iterator(monkeypatch) -> None:
    monkeypatch.setattr(
        pm.psutil,
        "process_iter",
        lambda attrs: iter([proc({"pid": 7, "name": "nc.exe", "cmdline": ""})]),
    )
    snapshot, flagged = pm.collect_processes()
    assert snapshot["total"] == 1
    assert flagged[0]["name"] == "nc.exe"
    assert flagged[0]["username"] is None


def test_process_run_emits_snapshot_then_suspicious() -> None:
    config = SimpleNamespace(process_interval_sec=0.01, suspicious_processes=["evil.exe"])
    stop = threading.Event()
    emitted: list[tuple[str, dict[str, Any]]] = []
    calls = {"n": 0}

    def collector(processes: list[str]) -> tuple[dict[str, Any], list[dict[str, Any]]]:
        calls["n"] += 1
        assert processes == ["evil.exe"]
        if calls["n"] == 1:
            raise RuntimeError("first pass fails")
        return {"total": 1}, [{"pid": 5, "name": "evil.exe"}]

    def emit(event_type: str, payload: dict[str, Any]) -> None:
        emitted.append((event_type, payload))
        if event_type == "process.suspicious":
            stop.set()

    pm.run(config, emit, stop, collector=collector)
    assert calls["n"] == 2
    assert emitted == [
        ("process.snapshot", {"total": 1}),
        ("process.suspicious", {"pid": 5, "name": "evil.exe"}),
    ]
