"""Safe executors for remote response actions (Phase 4).

Every action returns a ``{"status": "completed"|"failed", "result": {...},
"error": str|None}`` mapping. Safety gates:

* ``remote_actions_enabled`` (default False) must be enabled for any execution.
* ``dry_run_actions`` simulates every action without side effects.
* ``network_isolate`` additionally requires ``allow_network_isolation``; real
  isolation uses Windows Firewall rules that always expire after
  ``isolation_max_sec`` so a host cannot lock itself out permanently.
* ``quarantine_file`` moves files into ``quarantine_dir`` with SHA-256 metadata
  and never overwrites existing files on restore.
"""

from __future__ import annotations

import base64
import hashlib
import ipaddress
import json
import logging
import os
import re
import shutil
import socket
import subprocess
import sys
import tempfile
import threading
import uuid
from collections.abc import Callable, Mapping
from contextlib import suppress
from datetime import datetime, timezone
from io import BytesIO
from pathlib import Path
from typing import Any
from urllib.parse import urlparse

import psutil

logger = logging.getLogger(__name__)

SUPPORTED_KINDS = frozenset(
    {
        "kill_process",
        "network_isolate",
        "network_restore",
        "screen_capture",
        "quarantine_file",
        "restore_file",
    }
)
ISOLATE_BLOCK_RULE = "Sentinel-Isolate-Block"
ISOLATE_ALLOW_RULE = "Sentinel-Isolate-Allow-Manager"
MAX_SCREENSHOT_BYTES = 1_400_000
MAX_QUARANTINE_FILE_BYTES = 512 * 1024 * 1024
MIN_PID = 4
_QUARANTINE_ID_RE = re.compile(r"^[A-Za-z0-9_-]{1,64}$")
_FORMATS = {"png": "PNG", "jpeg": "JPEG"}


class ActionError(Exception):
    """Raised when an action cannot be executed safely or fails."""


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).isoformat()


def _sha256_file(path: Path, chunk_size: int = 65536) -> str:
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        for chunk in iter(lambda: handle.read(chunk_size), b""):
            digest.update(chunk)
    return digest.hexdigest()


def _as_pid(value: Any) -> int:
    if isinstance(value, bool) or not isinstance(value, int):
        raise ActionError("pid must be an integer")
    if value < MIN_PID:
        raise ActionError(f"pid must be >= {MIN_PID}")
    return value


def quarantine_root(config: Any) -> Path:
    """Return the quarantine directory configured for this agent."""
    configured = getattr(config, "quarantine_dir", None)
    if configured:
        return Path(configured).expanduser()
    return Path(tempfile.gettempdir()) / "sentinel_quarantine"


def kill_process(
    params: Mapping[str, Any],
    config: Any,
    *,
    dry_run: bool,
    proc_factory: Callable[[int], Any] = psutil.Process,
    self_pid: int | None = None,
) -> dict[str, Any]:
    """Terminate a suspicious process, optionally verifying its image name."""
    del config
    pid = _as_pid(params.get("pid"))
    own_pid = os.getpid() if self_pid is None else self_pid
    if pid == own_pid:
        raise ActionError("agent refuses to terminate its own process")
    expected_name = str(params.get("name") or "").strip().lower()
    if dry_run:
        return {
            "dry_run": True,
            "pid": pid,
            "name": expected_name or None,
            "terminated": False,
            "would_terminate": True,
        }
    try:
        proc = proc_factory(pid)
        actual_name = str(proc.name())
    except psutil.NoSuchProcess as exc:
        raise ActionError(f"process {pid} not found") from exc
    except psutil.Error as exc:
        raise ActionError(f"cannot inspect process {pid}: {type(exc).__name__}") from exc
    lowered = actual_name.lower()
    if expected_name and expected_name not in {lowered, lowered.removesuffix(".exe")}:
        raise ActionError(
            f"process name mismatch for pid {pid}: expected {expected_name}, found {actual_name}"
        )
    try:
        proc.terminate()
        try:
            proc.wait(timeout=2.0)
        except psutil.TimeoutExpired:
            proc.kill()
            proc.wait(timeout=2.0)
    except psutil.NoSuchProcess:
        pass  # already exited between inspection and terminate
    except psutil.Error as exc:
        raise ActionError(f"could not terminate process {pid}: {type(exc).__name__}") from exc
    return {"pid": pid, "name": actual_name, "terminated": True, "dry_run": False}


def quarantine_file(
    params: Mapping[str, Any],
    config: Any,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    """Move a suspicious file into quarantine and record its SHA-256 metadata."""
    raw = params.get("path")
    if not isinstance(raw, str) or not raw.strip() or "\x00" in raw:
        raise ActionError("quarantine_file requires a valid path")
    path = Path(raw.strip()).expanduser()
    if not path.is_absolute():
        raise ActionError("quarantine_file requires an absolute path")
    root = quarantine_root(config)
    try:
        if path.is_symlink() or not path.is_file():
            raise ActionError("quarantine_file target must be a regular file")
        size = path.stat().st_size
        resolved = path.resolve()
        if root.resolve() in resolved.parents or resolved == root.resolve():
            raise ActionError("file is already inside the quarantine directory")
        if size > MAX_QUARANTINE_FILE_BYTES:
            raise ActionError("file is too large to quarantine")
        digest = _sha256_file(path)
    except OSError as exc:
        raise ActionError(f"cannot access quarantine target: {type(exc).__name__}") from exc
    reason = str(params.get("reason") or "").strip()[:500]
    if dry_run:
        return {
            "dry_run": True,
            "path": str(path),
            "size": size,
            "sha256": digest,
            "quarantined": False,
            "would_quarantine": True,
        }
    stamp = int(datetime.now(timezone.utc).timestamp() * 1000)
    quarantine_id = f"q_{stamp}_{uuid.uuid4().hex[:10]}"
    payload_path = root / f"{quarantine_id}.bin"
    meta_path = root / f"{quarantine_id}.json"
    metadata = {
        "quarantine_id": quarantine_id,
        "original_path": str(path),
        "sha256": digest,
        "size": size,
        "reason": reason,
        "quarantined_at": _utc_now_iso(),
    }
    try:
        root.mkdir(parents=True, exist_ok=True)
        shutil.move(str(path), str(payload_path))
        meta_path.write_text(json.dumps(metadata, ensure_ascii=False), encoding="utf-8")
    except OSError as exc:
        if payload_path.exists() and not path.exists():
            with suppress(OSError):
                shutil.move(str(payload_path), str(path))
        raise ActionError(f"quarantine failed: {type(exc).__name__}") from exc
    return {
        "quarantine_id": quarantine_id,
        "path": str(path),
        "size": size,
        "sha256": digest,
        "reason": reason,
        "quarantined": True,
        "dry_run": False,
    }


def restore_file(
    params: Mapping[str, Any],
    config: Any,
    *,
    dry_run: bool,
) -> dict[str, Any]:
    """Restore a previously quarantined file after verifying its SHA-256."""
    quarantine_id = str(params.get("quarantine_id") or "").strip()
    if not _QUARANTINE_ID_RE.match(quarantine_id):
        raise ActionError("invalid quarantine_id")
    root = quarantine_root(config)
    payload_path = root / f"{quarantine_id}.bin"
    meta_path = root / f"{quarantine_id}.json"
    if dry_run:
        return {"dry_run": True, "quarantine_id": quarantine_id, "restored": False}
    try:
        metadata = json.loads(meta_path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise ActionError("quarantine entry not found") from exc
    except (OSError, ValueError) as exc:
        raise ActionError(f"invalid quarantine metadata: {type(exc).__name__}") from exc
    if not isinstance(metadata, dict):
        raise ActionError("invalid quarantine metadata")
    original_path = metadata.get("original_path")
    expected_digest = metadata.get("sha256")
    if not isinstance(original_path, str) or not isinstance(expected_digest, str):
        raise ActionError("invalid quarantine metadata")
    destination = Path(original_path)
    if not payload_path.is_file():
        raise ActionError("quarantined payload is missing")
    try:
        if _sha256_file(payload_path) != expected_digest:
            raise ActionError("quarantined payload failed integrity check")
        if destination.exists():
            raise ActionError("restore target already exists")
        destination.parent.mkdir(parents=True, exist_ok=True)
        shutil.move(str(payload_path), str(destination))
        meta_path.unlink(missing_ok=True)
    except OSError as exc:
        raise ActionError(f"restore failed: {type(exc).__name__}") from exc
    return {
        "quarantine_id": quarantine_id,
        "restored": True,
        "path": str(destination),
        "sha256": expected_digest,
        "dry_run": False,
    }


def _load_screen_grab() -> Callable[..., Any]:
    """Return ``PIL.ImageGrab.grab`` or raise a clear unsupported error."""
    try:
        from PIL import ImageGrab  # type: ignore[import-not-found]
    except Exception as exc:  # ImportError or missing native backend
        raise ActionError(
            "screen capture unsupported: Pillow (PIL) is not available on this agent"
        ) from exc
    return ImageGrab.grab


def screen_capture(
    params: Mapping[str, Any],
    config: Any,
    *,
    dry_run: bool,
    grab: Callable[..., Any] | None = None,
) -> dict[str, Any]:
    """Capture a screenshot and return it as base64 (png/jpeg) in the result."""
    del config
    fmt = str(params.get("format") or "png").strip().lower()
    if fmt not in _FORMATS:
        raise ActionError("format must be png or jpeg")
    monitor = params.get("monitor", 0)
    if isinstance(monitor, bool) or not isinstance(monitor, int) or not 0 <= monitor <= 8:
        raise ActionError("monitor must be an integer between 0 and 8")
    max_width = params.get("max_width")
    if max_width is not None and (
        isinstance(max_width, bool) or not isinstance(max_width, int) or not 16 <= max_width <= 8192
    ):
        raise ActionError("max_width must be an integer between 16 and 8192")
    if dry_run:
        return {
            "dry_run": True,
            "format": fmt,
            "monitor": monitor,
            "would_capture": True,
            "captured": False,
        }
    grab_fn = grab or _load_screen_grab()
    try:
        try:
            image = grab_fn(all_screens=monitor == 0)
        except TypeError:
            image = grab_fn()
    except ActionError:
        raise
    except Exception as exc:
        raise ActionError(f"screen capture failed: {type(exc).__name__}") from exc
    if max_width is not None and image.width > max_width:
        height = max(1, round(image.height * (max_width / image.width)))
        image = image.resize((max_width, height))
    if fmt == "jpeg" and getattr(image, "mode", "RGB") not in {"RGB", "L"}:
        image = image.convert("RGB")
    buffer = BytesIO()
    encoded = _FORMATS[fmt]
    try:
        if encoded == "JPEG":
            image.save(buffer, format=encoded, quality=80)
        else:
            image.save(buffer, format=encoded)
    except Exception as exc:
        raise ActionError(f"screenshot encoding failed: {type(exc).__name__}") from exc
    data = buffer.getvalue()
    if len(data) > MAX_SCREENSHOT_BYTES:
        raise ActionError("screenshot exceeds the transport size limit")
    return {
        "format": fmt,
        "monitor": monitor,
        "width": int(image.width),
        "height": int(image.height),
        "bytes": len(data),
        "image_base64": base64.b64encode(data).decode("ascii"),
        "dry_run": False,
    }


def _run_command(args: list[str], timeout: float = 20.0) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)


def _manager_ipv4(config: Any) -> str | None:
    hostname = urlparse(str(getattr(config, "manager_url", "") or "")).hostname
    if not hostname:
        return None
    try:
        infos = socket.getaddrinfo(hostname, None, socket.AF_INET)
    except OSError:
        return None
    for info in infos:
        address = info[4][0]
        if isinstance(address, str):
            return address
    return None


def _complement_remoteip(address: ipaddress.IPv4Address) -> str:
    """Return netsh ``remoteip`` ranges covering every IPv4 address except ``address``."""
    value = int(address)
    ranges: list[str] = []
    if value > 0:
        ranges.append(f"0.0.0.0-{ipaddress.IPv4Address(value - 1)}")
    if value < 2**32 - 1:
        ranges.append(f"{ipaddress.IPv4Address(value + 1)}-255.255.255.255")
    return ",".join(ranges)


def _delete_isolation_rules(runner: Callable[..., Any]) -> None:
    for rule in (ISOLATE_BLOCK_RULE, ISOLATE_ALLOW_RULE):
        with suppress(OSError, subprocess.SubprocessError):
            runner(["netsh", "advfirewall", "firewall", "delete", "rule", f"name={rule}"])


def network_isolate(
    params: Mapping[str, Any],
    config: Any,
    *,
    dry_run: bool,
    platform_name: str = sys.platform,
    runner: Callable[..., Any] = _run_command,
    manager_ip: str | None = None,
) -> dict[str, Any]:
    """Cut outbound network traffic through Windows Firewall rules (auto-expiring)."""
    allow_manager = bool(params.get("allow_manager"))
    if dry_run:
        return {
            "dry_run": True,
            "isolated": False,
            "allow_manager": allow_manager,
            "would_isolate": True,
        }
    if not getattr(config, "allow_network_isolation", False):
        raise ActionError(
            "network isolation is disabled on this agent "
            "(set allow_network_isolation / SENTINEL_ALLOW_NETWORK_ISOLATION)"
        )
    if platform_name != "win32":
        raise ActionError("network isolation is only supported on Windows agents")
    resolved_ip: str | None = None
    if allow_manager:
        resolved_ip = manager_ip or _manager_ipv4(config)
        if not resolved_ip:
            raise ActionError("cannot resolve the Manager address required for allow_manager")
        remoteip = _complement_remoteip(ipaddress.IPv4Address(resolved_ip))
    else:
        remoteip = "any"
    _delete_isolation_rules(runner)
    args = [
        "netsh",
        "advfirewall",
        "firewall",
        "add",
        "rule",
        f"name={ISOLATE_BLOCK_RULE}",
        "dir=out",
        "action=block",
        f"remoteip={remoteip}",
        "enable=yes",
        "profile=any",
    ]
    try:
        completed = runner(args)
    except (OSError, subprocess.SubprocessError) as exc:
        raise ActionError(f"network isolation command failed: {type(exc).__name__}") from exc
    if getattr(completed, "returncode", 1) != 0:
        detail = str(getattr(completed, "stderr", "") or "")[:200]
        raise ActionError(f"network isolation failed (netsh exit {completed.returncode}): {detail}")
    return {
        "isolated": True,
        "allow_manager": allow_manager,
        "manager_ip": resolved_ip,
        "rule": ISOLATE_BLOCK_RULE,
        "auto_restore_sec": float(getattr(config, "isolation_max_sec", 1800.0)),
        "dry_run": False,
    }


def network_restore(
    params: Mapping[str, Any],
    config: Any,
    *,
    dry_run: bool,
    platform_name: str = sys.platform,
    runner: Callable[..., Any] = _run_command,
) -> dict[str, Any]:
    """Remove Sentinel isolation firewall rules (always allowed as a safe action)."""
    del params, config
    if dry_run:
        return {"dry_run": True, "restored": False, "would_restore": True}
    if platform_name != "win32":
        raise ActionError("network restore is only supported on Windows agents")
    _delete_isolation_rules(runner)
    return {
        "restored": True,
        "rules_removed": [ISOLATE_BLOCK_RULE, ISOLATE_ALLOW_RULE],
        "dry_run": False,
    }


class ActionExecutor:
    """Dispatches one remote action at a time and enforces agent-side safety gates."""

    def __init__(
        self,
        config: Any,
        *,
        platform_name: str | None = None,
        runner: Callable[..., Any] | None = None,
        grab: Callable[..., Any] | None = None,
        proc_factory: Callable[[int], Any] | None = None,
        manager_ip: str | None = None,
    ) -> None:
        self.config = config
        self._platform = sys.platform if platform_name is None else platform_name
        self._runner = _run_command if runner is None else runner
        self._grab = grab
        self._proc_factory = psutil.Process if proc_factory is None else proc_factory
        self._manager_ip = manager_ip
        self._isolation_timer: threading.Timer | None = None
        self._lock = threading.Lock()

    def execute(self, action: Mapping[str, Any]) -> dict[str, Any]:
        """Execute one action dict and always return a result/error mapping."""
        kind = str(action.get("kind") or "")
        raw_params = action.get("params")
        params: Mapping[str, Any] = raw_params if isinstance(raw_params, Mapping) else {}
        try:
            if not getattr(self.config, "remote_actions_enabled", False):
                raise ActionError("remote actions are disabled on this agent")
            if kind not in SUPPORTED_KINDS:
                raise ActionError(f"unsupported action kind: {kind or 'unknown'}")
            dry_run = bool(getattr(self.config, "dry_run_actions", False))
            if kind == "kill_process":
                result = kill_process(
                    params,
                    self.config,
                    dry_run=dry_run,
                    proc_factory=self._proc_factory,
                )
            elif kind == "quarantine_file":
                result = quarantine_file(params, self.config, dry_run=dry_run)
            elif kind == "restore_file":
                result = restore_file(params, self.config, dry_run=dry_run)
            elif kind == "screen_capture":
                result = screen_capture(params, self.config, dry_run=dry_run, grab=self._grab)
            elif kind == "network_isolate":
                result = network_isolate(
                    params,
                    self.config,
                    dry_run=dry_run,
                    platform_name=self._platform,
                    runner=self._runner,
                    manager_ip=self._manager_ip,
                )
                if result.get("isolated"):
                    self._arm_auto_restore()
            else:  # network_restore
                result = network_restore(
                    params,
                    self.config,
                    dry_run=dry_run,
                    platform_name=self._platform,
                    runner=self._runner,
                )
                if result.get("restored"):
                    self._cancel_auto_restore()
            return {"status": "completed", "result": dict(result), "error": None}
        except ActionError as exc:
            return {"status": "failed", "result": {}, "error": str(exc)[:2000]}
        except Exception as exc:
            logger.exception(
                "Remote action failed unexpectedly",
                extra={"extra_fields": {"kind": kind, "error_type": type(exc).__name__}},
            )
            return {
                "status": "failed",
                "result": {},
                "error": f"unexpected error: {type(exc).__name__}"[:2000],
            }

    def _arm_auto_restore(self) -> None:
        delay = float(getattr(self.config, "isolation_max_sec", 1800.0))
        with self._lock:
            if self._isolation_timer is not None:
                self._isolation_timer.cancel()
            timer = threading.Timer(delay, self._auto_restore)
            timer.daemon = True
            self._isolation_timer = timer
            timer.start()

    def _cancel_auto_restore(self) -> None:
        with self._lock:
            if self._isolation_timer is not None:
                self._isolation_timer.cancel()
                self._isolation_timer = None

    def _auto_restore(self) -> None:
        logger.warning("Network isolation safety timer expired; restoring network rules")
        try:
            network_restore(
                {},
                self.config,
                dry_run=False,
                platform_name=self._platform,
                runner=self._runner,
            )
        except ActionError as exc:
            logger.error(
                "Automatic network restore failed",
                extra={"extra_fields": {"error": str(exc)}},
            )
        finally:
            with self._lock:
                self._isolation_timer = None

    def close(self) -> None:
        """Cancel any pending safety timer (does not change active firewall rules)."""
        self._cancel_auto_restore()
