"""Tests for sentinel_agent.modules.dlp."""

from __future__ import annotations

import os
import threading
import time
from pathlib import Path
from typing import Any

from sentinel_agent.modules import dlp

SAMPLE = (
    "-----BEGIN RSA PRIVATE KEY-----\n"
    "AKIA1234567890ABCDEF\n"
    "card 4111 1111 1111 1111 and iban DE89370400440532013000\n"
    "password = supersecretvalue123\n"
    "national 0499370899\n"
)


def test_mask_secret_and_checksum_helpers() -> None:
    assert dlp.mask_secret("abc") == "***"
    assert dlp.mask_secret("abcdefgh") == "abc****gh"
    assert dlp.luhn_valid("4111 1111 1111 1111") is True
    assert dlp.luhn_valid("4111-1111-1111-1112") is False
    assert dlp.luhn_valid("1234") is False
    assert dlp.valid_iran_national_id("0499370899") is True
    assert dlp.valid_iran_national_id("0499370898") is False
    assert dlp.valid_iran_national_id("1111111111") is False
    assert dlp.valid_iran_national_id("12345") is False


def test_scan_text_detects_masks_and_dedupes() -> None:
    findings = dlp.scan_text(SAMPLE)
    by_pattern = {item["pattern"]: item for item in findings}
    assert set(by_pattern) == {
        "private_key",
        "aws_access_key",
        "credit_card",
        "iban",
        "secret_assignment",
        "iran_national_id",
    }
    assert by_pattern["private_key"]["severity"] == "critical"
    assert by_pattern["private_key"]["match"] == "---" + "*" * 26 + "--"
    assert "PRIVATE" not in by_pattern["private_key"]["match"]
    assert "AKIA1234567890ABCDEF" not in by_pattern["aws_access_key"]["match"]
    assert by_pattern["aws_access_key"]["match"].startswith("AKI")
    assert by_pattern["aws_access_key"]["match"].endswith("EF")
    assert by_pattern["credit_card"]["severity"] == "high"
    assert by_pattern["credit_card"]["match"].startswith("411")
    assert "supersecretvalue123" not in by_pattern["secret_assignment"]["match"]
    assert by_pattern["secret_assignment"]["match"].endswith("23")
    assert by_pattern["iran_national_id"]["match"].startswith("049")
    assert dlp.scan_text("no secrets here") == []
    assert dlp.scan_text("") == []
    duplicate = dlp.scan_text("password=supersecretvalue123 password=supersecretvalue123")
    assert len(duplicate) == 1
    bad_card = dlp.scan_text("4111 1111 1111 1112")
    assert bad_card == []


def test_iter_text_files_and_read_text_for_scan(tmp_path: Path) -> None:
    root = tmp_path / "docs"
    root.mkdir()
    (root / "a.txt").write_text("hello", encoding="utf-8")
    (root / "bin.dat").write_bytes(b"\x00\x01\x02secret")
    nested = root / "nested"
    nested.mkdir()
    (nested / "b.txt").write_text("world", encoding="utf-8")
    single = tmp_path / "single.txt"
    single.write_text("one", encoding="utf-8")

    entries = list(dlp.iter_text_files([root, single, tmp_path / "missing"], 1024))
    paths = {Path(path).name for path, _ in entries}
    assert paths == {"a.txt", "b.txt", "single.txt"}
    assert dict((Path(p).name, t) for p, t in entries)["b.txt"] == "world"
    assert len(list(dlp.iter_text_files([root], 1024, max_files=1))) == 1
    assert dlp.read_text_for_scan(root / "a.txt") == "hello"
    assert dlp.read_text_for_scan(root / "bin.dat") == ""
    assert dlp.read_text_for_scan(tmp_path / "missing.txt") == ""
    link = root / "link.txt"
    try:
        os.symlink(single, link)
    except (OSError, NotImplementedError):
        pass
    else:
        names = {Path(path).name for path, _ in dlp.iter_text_files([root], 1024)}
        assert "link.txt" not in names


def test_dlp_monitor_inspect_dedupes_and_resets() -> None:
    monitor = dlp.DlpMonitor()
    first = monitor.inspect("/tmp/a.txt", "password=supersecretvalue123")
    assert len(first) == 1
    assert first[0]["path"] == "/tmp/a.txt"
    assert first[0]["file_size"] == len("password=supersecretvalue123")
    assert monitor.inspect("/tmp/a.txt", "password=supersecretvalue123") == []
    changed = monitor.inspect("/tmp/a.txt", "password=supersecretvalue999")
    assert len(changed) == 1
    other = monitor.inspect("/tmp/b.txt", "password=supersecretvalue123")
    assert len(other) == 1
    monitor.reset()
    assert len(monitor.inspect("/tmp/a.txt", "password=supersecretvalue999")) == 1


def test_collect_changed_texts_tracks_files_and_extractions(tmp_path: Path) -> None:
    target = tmp_path / "secret.txt"
    target.write_text("AKIA1234567890ABCDEF", encoding="utf-8")
    config = type(
        "Cfg",
        (),
        {"dlp_paths": [str(target), str(tmp_path / "missing")], "dlp_max_file_bytes": 4096},
    )()
    state: dict[str, tuple[int, int]] = {}
    first = dlp.collect_changed_texts(config, state)
    assert [Path(p).name for p, _ in first] == ["secret.txt"]
    assert dlp.collect_changed_texts(config, state) == []

    target.write_text("AKIA1234567890ABCDEF changed", encoding="utf-8")
    os.utime(target, ns=(target.stat().st_atime_ns, target.stat().st_mtime_ns + 1_000_000))
    changed = dlp.collect_changed_texts(config, state)
    assert len(changed) == 1 and "changed" in changed[0][1]

    extra = dlp.collect_changed_texts(
        config, state, extractions={"clipboard": "password=supersecretvalue123"}
    )
    assert extra == [("clipboard", "password=supersecretvalue123")]
    target.unlink()
    dlp.collect_changed_texts(config, state)
    assert str(target) not in state
    empty = type("Cfg", (), {"dlp_paths": [], "dlp_max_file_bytes": 100})()
    assert dlp.collect_changed_texts(empty, {}) == []


def test_dlp_run_disabled_and_enabled_deduped(tmp_path: Path) -> None:
    stop = threading.Event()
    stop.set()
    emitted: list[Any] = []
    disabled = type("Cfg", (), {"dlp_enabled": False})()
    dlp.run(disabled, lambda *a: emitted.append(a), stop)
    assert emitted == []

    stop = threading.Event()
    calls = {"n": 0}

    def provider() -> list[tuple[str, str]]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("scan failure")
        return [
            ("/tmp/leak.txt", SAMPLE),
            ("/tmp/clean.txt", "nothing to see"),
        ]

    config = type("Cfg", (), {"dlp_enabled": True, "dlp_interval_sec": 0.01})()
    emitted_events: list[tuple[str, dict[str, Any]]] = []
    worker = threading.Thread(
        target=dlp.run,
        args=(config, lambda t, p: emitted_events.append((t, p)), stop),
        kwargs={"provider": provider},
    )
    worker.start()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and len(emitted_events) < 6:
        time.sleep(0.01)
    time.sleep(0.05)
    stop.set()
    worker.join(timeout=2.0)
    assert len(emitted_events) == 6  # deduplicated across polls
    assert all(event_type == "dlp.violation" for event_type, _ in emitted_events)
    assert all(payload["path"] == "/tmp/leak.txt" for _, payload in emitted_events)
    assert "AKIA1234567890ABCDEF" not in repr(emitted_events)
