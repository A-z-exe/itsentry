"""Tests for sentinel_agent.modules.file_integrity."""

from __future__ import annotations

import hashlib
import threading
import time
from pathlib import Path
from types import SimpleNamespace
from typing import Any

import pytest

from sentinel_agent.modules import file_integrity as fi


def _config(tmp_path: Path, **overrides: Any) -> SimpleNamespace:
    base: dict[str, Any] = {
        "fim_enabled": True,
        "fim_paths": [str(tmp_path)],
        "fim_sensitive_patterns": [str(tmp_path / "etc")],
        "fim_baseline_file": None,
        "fim_interval_sec": 0.01,
        "fim_debounce_sec": 0.0,
    }
    base.update(overrides)
    return SimpleNamespace(**base)


def _wait_for(predicate: Any, timeout: float = 3.0) -> bool:
    deadline = time.monotonic() + timeout
    while time.monotonic() < deadline:
        if predicate():
            return True
        time.sleep(0.02)
    return predicate()


class FakeObserver:
    def __init__(self) -> None:
        self.handlers: list[tuple[Any, str, bool]] = []
        self.started = False
        self.stopped = False
        self.joined = False

    def schedule(self, handler: Any, path: str, recursive: bool = False) -> None:
        self.handlers.append((handler, path, recursive))

    def start(self) -> None:
        self.started = True

    def stop(self) -> None:
        self.stopped = True

    def join(self, timeout: float | None = None) -> None:
        self.joined = True


def _fs_event(kind: str, src: str, dest: str = "", *, is_directory: bool = False) -> Any:
    return SimpleNamespace(event_type=kind, is_directory=is_directory, src_path=src, dest_path=dest)


def test_sha256_file_matches_hashlib_in_chunks(tmp_path: Path) -> None:
    target = tmp_path / "blob.bin"
    data = b"sentinel" * 1000
    target.write_bytes(data)
    assert fi.sha256_file(target, chunk_size=64) == hashlib.sha256(data).hexdigest()
    with pytest.raises(OSError):
        fi.sha256_file(tmp_path / "missing.bin", chunk_size=64)


def test_sensitive_path_matching() -> None:
    patterns = ["/etc", "C:\\Windows\\System32\\config"]
    assert fi.is_sensitive_path("/etc/passwd", patterns)
    assert fi.is_sensitive_path("/ETC/shadow", patterns)
    assert fi.is_sensitive_path("c:/windows/system32/config/sam", patterns)
    assert not fi.is_sensitive_path("/etcetera/file", patterns)
    assert not fi.is_sensitive_path("/tmp/x", patterns)
    assert fi.normalize_for_match("C:\\A\\B\\") == "c:/a/b"
    assert not fi.is_sensitive_path("/etc", [""])


def test_baseline_detects_created_modified_deleted(tmp_path: Path) -> None:
    etc = tmp_path / "etc"
    etc.mkdir()
    first = etc / "hosts"
    first.write_text("127.0.0.1 localhost\n", encoding="utf-8")
    other = tmp_path / "notes.txt"
    other.write_text("hello", encoding="utf-8")
    nested = tmp_path / "sub" / "deep.txt"
    nested.parent.mkdir()
    nested.write_text("deep", encoding="utf-8")

    monitor = fi.FileIntegrityMonitor(
        [str(tmp_path)],
        [str(etc)],
        max_files=2,
        hash_func=lambda p: hashlib.sha256(Path(p).read_bytes()).hexdigest(),
    )
    baseline = monitor.build_baseline()
    assert len(baseline) == 2  # bounded by max_files

    monitor2 = fi.FileIntegrityMonitor([str(tmp_path), str(other)], [str(etc)], max_files=100)
    baseline2 = monitor2.build_baseline()
    assert str(first) in baseline2 and str(nested) in baseline2
    assert monitor2.scan_changes() == []

    first.write_text("10.0.0.1 host\n", encoding="utf-8")
    (etc / "new.conf").write_text("secret=1", encoding="utf-8")
    nested.unlink()
    events = monitor2.scan_changes()
    by_path = {event["path"]: event for event in events}
    assert by_path[str(first)]["action"] == "modified"
    assert by_path[str(first)]["sensitive"] is True
    assert by_path[str(first)]["previous_hash"] == baseline2[str(first)]
    assert by_path[str(first)]["hash"] != baseline2[str(first)]
    assert by_path[str(first)]["size"] > 0
    assert by_path[str(etc / "new.conf")]["action"] == "created"
    assert by_path[str(nested)]["action"] == "deleted"
    assert by_path[str(nested)]["hash"] is None
    assert by_path[str(nested)]["size"] is None
    assert monitor2.scan_changes() == []


def test_check_file_and_mark_deleted_edge_cases(tmp_path: Path) -> None:
    target = tmp_path / "file.txt"
    target.write_text("v1", encoding="utf-8")
    broken = tmp_path / "broken.txt"
    broken.write_text("x", encoding="utf-8")

    def flaky_hash(path: str) -> str:
        if path.endswith("broken.txt"):
            raise OSError("locked")
        return "hash-v1"

    monitor = fi.FileIntegrityMonitor([str(tmp_path)], hash_func=flaky_hash)
    created = monitor.check_file(str(target))
    assert created is not None and created["action"] == "created"
    assert monitor.check_file(str(target)) is None
    assert monitor.check_file(str(broken)) is None
    assert monitor.check_file(str(tmp_path / "absent.txt")) is None
    assert monitor.mark_deleted(str(tmp_path / "absent.txt")) is None

    monitor._hash_func = lambda _p: "hash-v2"
    modified = monitor.check_file(str(target))
    assert modified is not None and modified["action"] == "modified"
    assert modified["previous_hash"] == "hash-v1"
    target.unlink()
    deleted = monitor.check_file(str(target))
    assert deleted is not None and deleted["action"] == "deleted"
    assert monitor.check_file(str(target)) is None

    monitor.baseline[str(target)] = "old"
    assert monitor.mark_deleted(str(target)) is not None
    assert str(target) not in monitor.baseline


def test_baseline_persistence_and_errors(tmp_path: Path) -> None:
    baseline_file = tmp_path / "state" / "baseline.json"
    target = tmp_path / "data" / "a.txt"
    target.parent.mkdir()
    target.write_text("a", encoding="utf-8")
    monitor = fi.FileIntegrityMonitor([str(target.parent)], baseline_file=str(baseline_file))
    assert monitor.load_baseline() is False
    assert monitor.build_baseline()
    assert baseline_file.exists()

    loaded = fi.FileIntegrityMonitor([], baseline_file=str(baseline_file))
    assert loaded.load_baseline() is True
    assert loaded.baseline == monitor.baseline

    bad = tmp_path / "bad.json"
    bad.write_text("[1, 2]", encoding="utf-8")
    assert fi.FileIntegrityMonitor([], baseline_file=str(bad)).load_baseline() is False
    corrupt = tmp_path / "corrupt.json"
    corrupt.write_text("{not json", encoding="utf-8")
    assert fi.FileIntegrityMonitor([], baseline_file=str(corrupt)).load_baseline() is False
    missing = fi.FileIntegrityMonitor([], baseline_file=str(tmp_path / "nope" / "x.json"))
    assert missing.load_baseline() is False

    # Saving into a path blocked by a regular file logs a warning instead of raising.
    blocked = tmp_path / "blocked"
    blocked.write_text("i am a file", encoding="utf-8")
    failing = fi.FileIntegrityMonitor([], baseline_file=str(blocked / "child.json"))
    failing.save_baseline()
    no_file = fi.FileIntegrityMonitor([])
    no_file.save_baseline()


def test_handle_fs_event_created_modified_deleted_moved(tmp_path: Path) -> None:
    target = tmp_path / "app.conf"
    monitor = fi.FileIntegrityMonitor([str(tmp_path)], [str(tmp_path)])
    monitor.build_baseline()
    assert monitor.handle_fs_event("opened", str(target)) == []
    assert monitor.handle_fs_event("created", None) == []
    assert monitor.handle_fs_event("deleted", None) == []
    assert monitor.handle_fs_event("deleted", str(target)) == []

    target.write_text("one", encoding="utf-8")
    created = monitor.handle_fs_event("created", str(target))
    assert [event["action"] for event in created] == ["created"]
    assert monitor.handle_fs_event("modified", str(target)) == []
    target.write_text("two", encoding="utf-8")
    modified = monitor.handle_fs_event("modified", str(target))
    assert [event["action"] for event in modified] == ["modified"]
    assert modified[0]["sensitive"] is True

    moved = tmp_path / "moved.conf"
    target.rename(moved)
    events = monitor.handle_fs_event("moved", str(target), str(moved))
    assert [event["action"] for event in events] == ["deleted", "created"]
    assert events[1]["path"] == str(moved)
    assert monitor.handle_fs_event("moved", str(moved), str(moved)) == []
    assert monitor.handle_fs_event("moved", None, None) == []


def test_fim_collector_watchdog_mode_and_fallback(tmp_path: Path) -> None:
    secret = tmp_path / "etc"
    secret.mkdir()
    (secret / "passwd").write_text("root:x:0:0", encoding="utf-8")
    observer = FakeObserver()
    collector = fi.FimCollector(_config(tmp_path), observer_factory=lambda: observer)
    collector.prepare()
    assert collector.using_watchdog is True
    assert observer.started and len(observer.handlers) == 1
    handler, watched_path, recursive = observer.handlers[0]
    assert watched_path == str(tmp_path) and recursive is True

    handler.on_any_event(_fs_event("opened", str(secret / "passwd")))
    handler.on_any_event(_fs_event("created", str(tmp_path), is_directory=True))
    handler.on_any_event(_fs_event("created", str(secret / "shadow")))
    (secret / "shadow").write_text("root:*", encoding="utf-8")
    events = collector.poll()
    assert [event["path"] for event in events] == [str(secret / "shadow")]
    assert events[0]["action"] == "created"
    collector.poll()
    handler.on_any_event(_fs_event("modified", str(secret / "shadow")))
    (secret / "shadow").write_text("root:!!", encoding="utf-8")
    modified = collector.poll()
    assert [event["action"] for event in modified] == ["modified"]
    collector.stop()
    assert observer.stopped and observer.joined
    assert collector.using_watchdog is False
    collector.stop()  # idempotent

    # Polling fallback when no observer factory is available.
    polling = fi.FimCollector(_config(tmp_path), observer_factory=lambda: None)
    polling.prepare()
    assert polling.using_watchdog is False
    (secret / "new.txt").write_text("x", encoding="utf-8")
    polled = polling.poll()
    assert [event["path"] for event in polled] == [str(secret / "new.txt")]


def test_fim_collector_handles_watchdog_failures(tmp_path: Path) -> None:
    (tmp_path / "f.txt").write_text("x", encoding="utf-8")

    def broken_factory() -> Any:
        raise RuntimeError("cannot create observer")

    failing = fi.FimCollector(_config(tmp_path), observer_factory=broken_factory)
    failing.prepare()
    assert failing.using_watchdog is False

    class BadObserver(FakeObserver):
        def __init__(self, *, fail_schedule: bool = False, fail_start: bool = False) -> None:
            super().__init__()
            self.fail_schedule = fail_schedule
            self.fail_start = fail_start

        def schedule(self, handler: Any, path: str, recursive: bool = False) -> None:
            if self.fail_schedule:
                raise OSError("permission denied")
            super().schedule(handler, path, recursive)

        def start(self) -> None:
            if self.fail_start:
                raise RuntimeError("inotify limit")
            super().start()

    bad_schedule = fi.FimCollector(
        _config(tmp_path, fim_paths=[str(tmp_path)]),
        observer_factory=lambda: BadObserver(fail_schedule=True),
    )
    bad_schedule.prepare()
    assert bad_schedule.using_watchdog is False

    bad_start = fi.FimCollector(
        _config(tmp_path), observer_factory=lambda: BadObserver(fail_start=True)
    )
    bad_start.prepare()
    assert bad_start.using_watchdog is False

    # Non-existent watched roots result in nothing to schedule → polling mode.
    missing = fi.FimCollector(
        _config(tmp_path, fim_paths=[str(tmp_path / "missing" / "sub")]),
        observer_factory=FakeObserver,
    )
    missing.prepare()
    assert missing.using_watchdog is False

    # Pre-existing baseline file is loaded instead of rebuilt.
    baseline_file = tmp_path / "baseline.json"
    baseline_file.write_text("{}", encoding="utf-8")
    load_observer = FakeObserver()
    existing = fi.FimCollector(
        _config(tmp_path, fim_baseline_file=str(baseline_file)),
        observer_factory=lambda: load_observer,
    )
    existing.prepare()
    assert existing.monitor.baseline == {}
    existing.stop()


def test_file_integrity_run_emits_events_until_stopped(tmp_path: Path) -> None:
    watch = tmp_path / "watch"
    watch.mkdir()
    (watch / "seed.txt").write_text("seed", encoding="utf-8")
    emitted: list[tuple[str, dict[str, Any]]] = []
    stop = threading.Event()
    worker = threading.Thread(
        target=fi.run,
        args=(_config(watch), lambda kind, payload: emitted.append((kind, payload)), stop),
        kwargs={"collector": fi.FimCollector(_config(watch), observer_factory=lambda: None)},
    )
    worker.start()
    time.sleep(0.05)
    (watch / "intruder.sh").write_text("echo pwned", encoding="utf-8")
    assert _wait_for(lambda: len(emitted) >= 1)
    stop.set()
    worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert emitted[0][0] == "fim.event"
    assert emitted[0][1]["path"].endswith("intruder.sh")
    assert emitted[0][1]["action"] == "created"


def test_file_integrity_run_disabled_waits_for_stop() -> None:
    stop = threading.Event()
    config = _config(Path("."), fim_enabled=False)
    emitted: list[Any] = []
    worker = threading.Thread(target=fi.run, args=(config, lambda k, p: emitted.append(k), stop))
    worker.start()
    time.sleep(0.03)
    assert worker.is_alive()
    stop.set()
    worker.join(timeout=2.0)
    assert not worker.is_alive()
    assert emitted == []


def test_watchdog_handler_bridge_filters_and_forwards() -> None:
    import queue

    events_queue: "queue.Queue[tuple[str, str | None, str | None]]" = queue.Queue()
    handler = fi._make_handler(events_queue)
    handler.on_any_event(_fs_event("created", "a.txt", is_directory=True))
    handler.on_any_event(_fs_event("opened", "b.txt"))
    handler.on_any_event(_fs_event("modified", "c.txt"))
    assert events_queue.get_nowait() == ("modified", "c.txt", None)

    observer = fi._default_observer_factory()
    if observer is not None:
        assert hasattr(observer, "schedule")
