"""File Integrity Monitor: ``watchdog`` events + sha256 baseline comparison.

The monitor hashes every file under the configured paths, keeps an in-memory
(and optionally JSON-persisted) baseline and reports ``created`` / ``modified``
/ ``deleted`` changes as ``fim.event`` payloads. Files matching a sensitive
path pattern are flagged with ``sensitive: true`` so the Manager raises a
critical ``SENSITIVE_FILE_CHANGE`` alert instead of a regular FIM violation.

Watchdog is optional at runtime: when unavailable (or when no directory can be
watched) the module degrades to periodic polling via ``fim_interval_sec``.
"""

from __future__ import annotations

import json
import logging
import os
import queue
import threading
from collections.abc import Callable
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

CHUNK_SIZE = 1024 * 1024
MAX_FILES = 5000
FS_EVENT_TYPES = {"created", "modified", "deleted", "moved"}


def sha256_file(path: str | os.PathLike[str], chunk_size: int = CHUNK_SIZE) -> str:
    """Return the hex sha256 digest of a file (streamed in chunks)."""
    import hashlib

    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        while True:
            chunk = handle.read(chunk_size)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def normalize_for_match(path: str) -> str:
    """Normalize a path for cross-platform prefix matching (POSIX, lowercase)."""
    return path.replace("\\", "/").strip().rstrip("/").lower()


def is_sensitive_path(path: str, patterns: list[str] | tuple[str, ...]) -> bool:
    """Return True when *path* equals or lies under one of *patterns*."""
    normalized = normalize_for_match(path)
    for pattern in patterns:
        candidate = normalize_for_match(pattern)
        if candidate and (normalized == candidate or normalized.startswith(candidate + "/")):
            return True
    return False


class FileIntegrityMonitor:
    """Maintains a path → sha256 baseline and turns changes into FIM events."""

    def __init__(
        self,
        paths: list[str],
        sensitive_patterns: list[str] | None = None,
        baseline_file: str | None = None,
        *,
        max_files: int = MAX_FILES,
        hash_func: Callable[[str], str] | None = None,
    ) -> None:
        self.paths = [os.path.abspath(path) for path in paths if str(path).strip()]
        self.sensitive_patterns = list(sensitive_patterns or [])
        self.baseline_file = baseline_file
        self.max_files = max_files
        self._hash_func = hash_func or sha256_file
        self.baseline: dict[str, str] = {}
        # Re-entrant: full rescans hold the lock while calling check_file/mark_deleted.
        self._lock = threading.RLock()

    # ------------------------------------------------------------- baseline
    def _hash(self, path: str) -> str | None:
        try:
            return self._hash_func(path)
        except (OSError, ValueError):
            return None

    def _walk(self) -> list[str]:
        """Return regular files under the watched paths (bounded by max_files)."""
        found: list[str] = []
        for root in self.paths:
            if os.path.isfile(root):
                found.append(root)
            elif os.path.isdir(root):
                for dirpath, dirnames, filenames in os.walk(root):
                    dirnames.sort()
                    for name in sorted(filenames):
                        full = os.path.join(dirpath, name)
                        if os.path.isfile(full) and not os.path.islink(full):
                            found.append(os.path.abspath(full))
                            if len(found) >= self.max_files:
                                return found
            if len(found) >= self.max_files:
                break
        return found

    def build_baseline(self) -> dict[str, str]:
        """Hash all watched files and store the result as the new baseline."""
        baseline: dict[str, str] = {}
        for path in self._walk():
            digest = self._hash(path)
            if digest is not None:
                baseline[path] = digest
        with self._lock:
            self.baseline = baseline
        self.save_baseline()
        return dict(baseline)

    def load_baseline(self) -> bool:
        """Load a persisted baseline; return False when unavailable/invalid."""
        if not self.baseline_file:
            return False
        try:
            text = Path(self.baseline_file).read_text(encoding="utf-8")
            data = json.loads(text)
        except (OSError, ValueError):
            return False
        if not isinstance(data, dict):
            return False
        with self._lock:
            self.baseline = {str(key): str(value) for key, value in data.items()}
        return True

    def save_baseline(self) -> None:
        """Persist the baseline JSON when ``baseline_file`` is configured."""
        if not self.baseline_file:
            return
        try:
            target = Path(self.baseline_file)
            target.parent.mkdir(parents=True, exist_ok=True)
            with self._lock:
                payload = json.dumps(self.baseline, ensure_ascii=False, indent=2, sort_keys=True)
            target.write_text(payload, encoding="utf-8")
        except OSError:
            logger.warning("Could not persist FIM baseline", exc_info=True)

    # --------------------------------------------------------------- events
    def _make_event(
        self, path: str, action: str, old_hash: str | None, new_hash: str | None
    ) -> dict[str, Any]:
        try:
            size: int | None = os.path.getsize(path) if os.path.isfile(path) else None
        except OSError:
            size = None
        return {
            "path": path,
            "action": action,
            "hash": new_hash,
            "previous_hash": old_hash,
            "size": size,
            "sensitive": is_sensitive_path(path, self.sensitive_patterns),
        }

    def check_file(self, path: str) -> dict[str, Any] | None:
        """Compare one file with the baseline, update it and return an event."""
        full = os.path.abspath(path)
        with self._lock:
            old_hash = self.baseline.get(full)
            if os.path.isfile(full):
                digest = self._hash(full)
                if digest is None:
                    return None
                if old_hash is None:
                    self.baseline[full] = digest
                    return self._make_event(full, "created", None, digest)
                if old_hash != digest:
                    self.baseline[full] = digest
                    return self._make_event(full, "modified", old_hash, digest)
                return None
            if old_hash is not None:
                del self.baseline[full]
                return self._make_event(full, "deleted", old_hash, None)
            return None

    def mark_deleted(self, path: str) -> dict[str, Any] | None:
        """Emit a ``deleted`` event when *path* existed in the baseline."""
        full = os.path.abspath(path)
        with self._lock:
            old_hash = self.baseline.pop(full, None)
        if old_hash is None:
            return None
        return self._make_event(full, "deleted", old_hash, None)

    def handle_fs_event(
        self, event_type: str, src_path: str | None, dest_path: str | None = None
    ) -> list[dict[str, Any]]:
        """Turn a raw filesystem notification into zero or more FIM events."""
        kind = (event_type or "").strip().lower()
        if kind not in FS_EVENT_TYPES:
            return []
        events: list[dict[str, Any]] = []
        if kind == "deleted":
            if src_path:
                event = self.mark_deleted(src_path)
                if event:
                    events.append(event)
        elif kind == "moved":
            if src_path and src_path != dest_path:
                event = self.mark_deleted(src_path)
                if event:
                    events.append(event)
            if dest_path:
                event = self.check_file(dest_path)
                if event:
                    events.append(event)
        elif src_path:
            event = self.check_file(src_path)
            if event:
                events.append(event)
        return events

    def scan_changes(self) -> list[dict[str, Any]]:
        """Full rescan: diff disk state against the baseline (polling mode)."""
        events: list[dict[str, Any]] = []
        with self._lock:
            for path in self._walk():
                event = self.check_file(path)
                if event:
                    events.append(event)
            known = list(self.baseline)
        for path in known:
            if not os.path.isfile(path):
                event = self.mark_deleted(path)
                if event:
                    events.append(event)
        events.sort(key=lambda item: item["path"])
        if events:
            self.save_baseline()
        return events


# ----------------------------------------------------------------- watchdog
def _default_observer_factory() -> Any:
    """Create a watchdog ``Observer`` (or return None when unavailable)."""
    try:
        from watchdog.observers import Observer

        return Observer()
    except Exception:  # import error or unsupported platform
        logger.info("watchdog is unavailable; falling back to FIM polling")
        return None


def _make_handler(events_queue: "queue.Queue[tuple[str, str | None, str | None]]") -> Any:
    from watchdog.events import FileSystemEventHandler

    class _Handler(FileSystemEventHandler):
        def on_any_event(self, event: Any) -> None:
            kind = (getattr(event, "event_type", "") or "").lower()
            if kind not in FS_EVENT_TYPES or getattr(event, "is_directory", False):
                return
            src = getattr(event, "src_path", None)
            dest = getattr(event, "dest_path", None) or None
            events_queue.put((kind, str(src) if src else None, str(dest) if dest else None))

    return _Handler()


class FimCollector:
    """Combines the baseline monitor with watchdog notifications or polling."""

    def __init__(
        self,
        config: Any,
        *,
        monitor: FileIntegrityMonitor | None = None,
        observer_factory: Callable[[], Any] | None = None,
    ) -> None:
        self.monitor = monitor or FileIntegrityMonitor(
            list(getattr(config, "fim_paths", []) or []),
            list(getattr(config, "fim_sensitive_patterns", []) or []),
            getattr(config, "fim_baseline_file", None),
        )
        self._observer_factory = observer_factory or _default_observer_factory
        self._queue: "queue.Queue[tuple[str, str | None, str | None]]" = queue.Queue()
        self._observer: Any = None

    @property
    def using_watchdog(self) -> bool:
        return self._observer is not None

    def prepare(self) -> None:
        """Load/build the baseline and start a watchdog observer when possible."""
        if not (self.monitor.baseline_file and self.monitor.load_baseline()):
            self.monitor.build_baseline()
        try:
            observer = self._observer_factory()
        except Exception:
            logger.warning("Could not create watchdog observer; using polling", exc_info=True)
            observer = None
        if observer is None:
            return
        try:
            handler = _make_handler(self._queue)
        except Exception:
            logger.warning("Could not create watchdog handler; using polling", exc_info=True)
            return
        scheduled = 0
        for root in self.monitor.paths:
            watch_dir = root if os.path.isdir(root) else os.path.dirname(root)
            if not os.path.isdir(watch_dir):
                continue
            try:
                observer.schedule(handler, watch_dir, recursive=True)
                scheduled += 1
            except OSError:
                logger.warning("Cannot watch directory %s", watch_dir, exc_info=True)
        if not scheduled:
            return
        try:
            observer.start()
        except Exception:
            logger.warning("Could not start watchdog observer; using polling", exc_info=True)
            return
        self._observer = observer

    def poll(self) -> list[dict[str, Any]]:
        """Drain pending watchdog notifications or run a polling rescan."""
        if self._observer is None:
            return self.monitor.scan_changes()
        events: list[dict[str, Any]] = []
        while True:
            try:
                kind, src, dest = self._queue.get_nowait()
            except queue.Empty:
                break
            events.extend(self.monitor.handle_fs_event(kind, src, dest))
        if events:
            self.monitor.save_baseline()
        return events

    def stop(self) -> None:
        """Stop the watchdog observer if one is running."""
        if self._observer is None:
            return
        try:
            self._observer.stop()
            self._observer.join(timeout=2.0)
        except Exception:
            logger.warning("Error while stopping watchdog observer", exc_info=True)
        self._observer = None


def run(
    config: Any,
    emit: Callable[[str, dict[str, Any]], None],
    stop_event: threading.Event,
    *,
    collector: FimCollector | None = None,
) -> None:
    """Emit ``fim.event`` payloads for file changes until *stop_event* is set."""
    if not getattr(config, "fim_enabled", True):
        stop_event.wait()
        return
    fim = collector or FimCollector(config)
    try:
        fim.prepare()
        interval = 1.0 if fim.using_watchdog else float(config.fim_interval_sec)
        while not stop_event.wait(interval):
            for payload in fim.poll():
                emit("fim.event", payload)
            if stop_event.is_set():
                break
    except Exception:
        logger.exception("File integrity monitor stopped unexpectedly")
    finally:
        fim.stop()
