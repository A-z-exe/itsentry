"""Process monitoring: snapshots and suspicious-process detection.

``collect_processes`` uses ``psutil.process_iter`` (injectable for tests) and a
small, deterministic :func:`risk_score` heuristic. It emits nothing itself;
the loop emits ``process.snapshot`` once per interval and one
``process.suspicious`` event per flagged process.
"""

from __future__ import annotations

import logging
import threading
from collections.abc import Callable, Iterable
from typing import Any

import psutil

from sentinel_agent.config import DEFAULT_SUSPICIOUS_PROCESSES

logger = logging.getLogger(__name__)

MAX_CMDLINE_CHARS = 512
MAX_TOP_RISK = 5
SUSPICIOUS_THRESHOLD = 3
NAME_MATCH_SCORE = 3

# Command-line fragments commonly abused by scripted / "living-off-the-land" attacks.
SUSPICIOUS_CMDLINE_INDICATORS: tuple[str, ...] = (
    "-enc",
    "-encodedcommand",
    "encodedcommand",
    "-urlcache",
    "downloadstring",
    "downloadfile",
    "invoke-expression",
    "iex(",
    "iex ",
    "frombase64string",
    "bitsadmin",
    "wmic process call create",
    "-windowstyle hidden",
    "-w hidden",
    "regsvr32 /s /n /u /i",
)

PS_MODULES: tuple[str, ...] = (
    "powershell.exe",
    "powershell",
    "pwsh.exe",
    "pwsh",
    "cmd.exe",
    "wscript.exe",
    "cscript.exe",
    "mshta.exe",
)


def _basename(name: str) -> str:
    cleaned = (name or "").strip().lower()
    return cleaned.replace("/", "\\").rsplit("\\", 1)[-1]


def _cmdline_text(cmdline: Any) -> str:
    if isinstance(cmdline, (list, tuple)):
        return " ".join(str(part) for part in cmdline if part is not None)
    if cmdline is None:
        return ""
    return str(cmdline)


def risk_score(
    name: str,
    cmdline: str = "",
    suspicious_processes: list[str] | None = None,
) -> int:
    """Return a 0..10 heuristic risk score for a process."""
    watchlist = {
        _basename(entry)
        for entry in (suspicious_processes or DEFAULT_SUSPICIOUS_PROCESSES)
        if entry and entry.strip()
    }
    proc_name = _basename(name)
    score = NAME_MATCH_SCORE if proc_name in watchlist else 0

    lowered = (cmdline or "").lower()
    indicator_hits = 0
    for indicator in SUSPICIOUS_CMDLINE_INDICATORS:
        if indicator in lowered:
            indicator_hits += 1
    score += min(indicator_hits, 3)
    # An interpreter/script host with obfuscated arguments is extra suspicious.
    if indicator_hits and proc_name in PS_MODULES:
        score += 1
    return min(score, 10)


def collect_processes(
    suspicious_processes: list[str] | None = None,
    process_iter: Callable[..., Iterable[Any]] | None = None,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Return ``(snapshot_payload, suspicious_payloads)`` for the current processes."""
    iterator = process_iter or psutil.process_iter
    watchlist = [
        _basename(entry)
        for entry in (suspicious_processes or DEFAULT_SUSPICIOUS_PROCESSES)
        if entry and entry.strip()
    ]
    total = 0
    flagged: list[dict[str, Any]] = []
    top: list[dict[str, Any]] = []

    try:
        processes = iterator(["pid", "name", "username", "cmdline"])
        for proc in processes:
            info = getattr(proc, "info", None)
            if not isinstance(info, dict):
                continue
            total += 1
            name = str(info.get("name") or "")
            cmdline = _cmdline_text(info.get("cmdline"))
            username = info.get("username")
            score = risk_score(name, cmdline, suspicious_processes)
            if score <= 0:
                continue
            pid = info.get("pid")
            top.append({"pid": pid, "name": name, "risk_score": score})
            if _basename(name) in watchlist or score >= SUSPICIOUS_THRESHOLD:
                flagged.append(
                    {
                        "pid": pid,
                        "name": name,
                        "cmdline": cmdline[:MAX_CMDLINE_CHARS],
                        "username": str(username) if username is not None else None,
                        "risk_score": score,
                    }
                )
    except Exception:  # psutil errors are usually per-process; keep partial results
        logger.exception("Process enumeration aborted early")

    top.sort(key=lambda item: (-int(item["risk_score"]), str(item["name"])))
    snapshot = {
        "total": total,
        "suspicious_count": len(flagged),
        "top_risk": top[:MAX_TOP_RISK],
    }
    return snapshot, flagged


def run(
    config: Any,
    emit: Callable[[str, dict[str, Any]], None],
    stop_event: threading.Event,
    *,
    collector: Callable[[list[str]], tuple[dict[str, Any], list[dict[str, Any]]]] | None = None,
) -> None:
    """Emit process snapshots and suspicious-process events on each interval."""
    collect = collector or collect_processes
    while not stop_event.wait(config.process_interval_sec):
        try:
            snapshot, flagged = collect(config.suspicious_processes)
        except Exception:
            logger.exception("Process collection failed")
            continue
        emit("process.snapshot", snapshot)
        for item in flagged:
            emit("process.suspicious", item)
