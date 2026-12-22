"""Tests for sentinel_agent.modules.dns_monitor."""

from __future__ import annotations

import subprocess
import threading
import time
from pathlib import Path
from typing import Any

import pytest

from sentinel_agent.modules import dns_monitor


def test_normalize_domain_and_entropy() -> None:
    assert dns_monitor.normalize_domain(" Example.COM. ") == "example.com"
    assert dns_monitor.normalize_domain("bad domain") is None
    assert dns_monitor.normalize_domain("singlelabel") is None
    assert dns_monitor.normalize_domain("") is None
    assert dns_monitor.normalize_domain("a" * 260 + ".com") is None
    assert dns_monitor.domain_entropy("") == 0.0
    assert dns_monitor.domain_entropy("....") == 0.0
    assert dns_monitor.domain_entropy("aaaa.example") == round(
        dns_monitor.domain_entropy("aaaa.example"), 3
    )
    assert dns_monitor.domain_entropy("aabb") == 1.0
    assert dns_monitor.domain_entropy("a1b2c3d4e5f6g7h8.example") > 3.0


def test_parse_displaydns_and_dns_log() -> None:
    display = (
        "Windows IP Configuration\n"
        "    Record Name . . . . . : Example.COM.\n"
        "    Record Name . . . . . : example.com\n"
        "    Record Name . . . . . : cdn.bad.test\n"
        "    Name: not a domain\n"
        "    Record Name : singlelabel\n"
    )
    assert dns_monitor.parse_displaydns(display) == ["example.com", "cdn.bad.test"]
    assert dns_monitor.parse_displaydns("") == []
    log = (
        "dnsmasq[1]: query[A] Example.com. from 10.0.0.5\n"
        "dnsmasq[1]: query[AAAA] tunnel.evil.test from 10.0.0.5\n"
        "forwarded tunnel.evil.test to 8.8.8.8\n"
        "qname=foo.bar.baz\n"
        "query: plain.example\n"
        "dns event for hidden.example ok\n"
        "unrelated line\n"
    )
    assert dns_monitor.parse_dns_log(log) == [
        "example.com",
        "tunnel.evil.test",
        "foo.bar.baz",
        "plain.example",
        "hidden.example",
    ]
    assert dns_monitor.parse_dns_log("") == []


class FakeCompleted:
    def __init__(self, returncode: int, stdout: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout


def test_collect_recent_queries_sources(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    log_file = tmp_path / "dns.log"
    log_file.write_text("query[A] example.com from 1.2.3.4\nquery[A] bad.test from 1.2.3.4\n")
    config = type("Cfg", (), {"dns_log_path": str(log_file)})()
    assert dns_monitor.collect_recent_queries(config) == ["example.com", "bad.test"]
    missing = type("Cfg", (), {"dns_log_path": str(tmp_path / "missing.log")})()
    assert dns_monitor.collect_recent_queries(missing) == []

    no_log = type("Cfg", (), {"dns_log_path": None})()
    monkeypatch.setattr(dns_monitor.platform, "system", lambda: "Linux")
    assert dns_monitor.collect_recent_queries(no_log) == []

    monkeypatch.setattr(dns_monitor.platform, "system", lambda: "Windows")
    monkeypatch.setattr(
        dns_monitor.subprocess,
        "run",
        lambda *a, **k: FakeCompleted(0, "  Record Name . . . . . : Cache.Test.\n"),
    )
    assert dns_monitor.collect_recent_queries(no_log) == ["cache.test"]
    monkeypatch.setattr(dns_monitor.subprocess, "run", lambda *a, **k: FakeCompleted(1, ""))
    assert dns_monitor.collect_recent_queries(no_log) == []

    def fail(*args: Any, **kwargs: Any) -> Any:
        raise OSError("no ipconfig")

    monkeypatch.setattr(dns_monitor.subprocess, "run", fail)
    assert dns_monitor.collect_recent_queries(no_log) == []

    def timeout(*args: Any, **kwargs: Any) -> Any:
        raise subprocess.TimeoutExpired("ipconfig", 5)

    monkeypatch.setattr(dns_monitor.subprocess, "run", timeout)
    assert dns_monitor.collect_recent_queries(no_log) == []


def test_detector_reasons_cooldown_and_windows() -> None:
    detector = dns_monitor.DnsAnomalyDetector(
        ["Evil.Test", "*.bad.example"],
        max_domain_length=20,
        query_threshold=3,
        window_sec=5.0,
        entropy_threshold=3.0,
        cooldown_sec=10.0,
        suspicious_tlds=["xyz"],
    )
    assert detector.observe("not a domain") is None
    assert detector.observe("example.com", ts=0.0) is None
    assert detector.observe("example.com", ts=1.0) is None

    blocked = detector.observe("evil.test", ts=1.0)
    assert blocked is not None
    assert blocked["reasons"] == ["blocklisted"]
    assert blocked["reason"] == "blocklisted"
    assert blocked["query_count"] == 1
    sub = detector.observe("sub.evil.test", ts=2.0)
    assert sub is not None and sub["reasons"] == ["blocklisted"]
    assert detector.observe("sub.evil.test", ts=3.0) is None  # cooldown per domain
    assert detector.observe("evil.test", ts=20.0)["reason"] == "blocklisted"

    suffix = detector.observe("host.bad.example", ts=30.0)
    assert suffix is not None and suffix["reasons"] == ["blocklisted"]
    assert detector.observe("bad.example", ts=50.0)["reasons"] == ["blocklisted"]

    long_domain = detector.observe("abcdefghijklmnop.qrst", ts=60.0)
    assert long_domain is not None and "long_domain" in long_domain["reasons"]
    assert long_domain["length"] == len("abcdefghijklmnop.qrst")

    tld = detector.observe("promo.xyz", ts=70.0)
    assert tld is not None and tld["reasons"] == ["suspicious_tld"]

    tunnel = detector.observe("a1b2c3d4e5f6g7h8.example", ts=80.0)
    assert tunnel is not None
    assert "high_entropy" in tunnel["reasons"]
    assert "long_domain" in tunnel["reasons"]
    # Query burst: three queries inside the window trigger on the third.
    first = detector.observe("burst.example", ts=100.0)
    second = detector.observe("burst.example", ts=101.0)
    third = detector.observe("burst.example", ts=102.0)
    assert first is None and second is None
    assert third is not None
    assert third["reasons"] == ["query_burst"]
    assert third["query_count"] == 3
    assert third["window_sec"] == 5.0
    assert detector.observe("burst.example", ts=103.0) is None  # cooldown
    # After the cooldown and outside the old window the burst must re-accumulate.
    assert detector.observe("burst.example", ts=120.0) is None
    assert detector.observe("burst.example", ts=121.0) is None
    assert detector.observe("burst.example", ts=122.0)["reasons"] == ["query_burst"]

    detector.reset()
    assert detector.observe("evil.test", ts=1.0)["reason"] == "blocklisted"


def test_detector_high_entropy_and_defaults() -> None:
    detector = dns_monitor.DnsAnomalyDetector(entropy_threshold=2.5, cooldown_sec=0.0)
    entropy_domain = "a1b2c3d4e5f6g7h8.example"
    assert dns_monitor.domain_entropy(entropy_domain) >= 2.5
    payload = detector.observe(entropy_domain, ts=1.0)
    assert payload is not None
    assert "high_entropy" in payload["reasons"]
    assert payload["entropy"] >= 2.5
    # A short first label never triggers high_entropy even with a high threshold.
    short = dns_monitor.DnsAnomalyDetector(entropy_threshold=0.0, cooldown_sec=0.0)
    assert short.observe("example.com", ts=1.0) is None
    # Blocklisted domains are not double-reported for entropy.
    combo = dns_monitor.DnsAnomalyDetector(
        ["a1b2c3d4e5f6g7h8.example"], entropy_threshold=0.0, cooldown_sec=0.0
    )
    assert combo.observe("a1b2c3d4e5f6g7h8.example", ts=1.0)["reasons"] == ["blocklisted"]
    # Default cooldown suppresses a second report for the same domain.
    default_detector = dns_monitor.DnsAnomalyDetector(["evil.test"])
    assert default_detector.observe("evil.test", ts=1.0) is not None
    assert default_detector.observe("evil.test", ts=2.0) is None


def test_dns_run_disabled_and_enabled() -> None:
    stop = threading.Event()
    stop.set()
    emitted: list[Any] = []
    dns_monitor.run(
        type("Cfg", (), {"dns_monitor_enabled": False})(), lambda *a: emitted.append(a), stop
    )
    assert emitted == []

    stop = threading.Event()
    calls = {"n": 0}

    def provider() -> list[str]:
        calls["n"] += 1
        if calls["n"] == 1:
            raise RuntimeError("collector failure")
        return ["evil.test", "example.com", "evil.test", "promo.xyz"]

    config = type(
        "Cfg",
        (),
        {
            "dns_monitor_enabled": True,
            "dns_interval_sec": 0.01,
            "dns_blocklist": ["evil.test"],
            "dns_max_domain_length": 50,
            "dns_query_threshold": 20,
            "dns_window_sec": 10.0,
            "dns_entropy_threshold": 3.6,
            "dns_anomaly_cooldown_sec": 300.0,
            "dns_suspicious_tlds": ["xyz"],
        },
    )()
    events: list[tuple[str, dict[str, Any]]] = []
    worker = threading.Thread(
        target=dns_monitor.run,
        args=(config, lambda t, p: events.append((t, p)), stop),
        kwargs={"provider": provider},
    )
    worker.start()
    deadline = time.monotonic() + 3.0
    while time.monotonic() < deadline and len(events) < 2:
        time.sleep(0.01)
    time.sleep(0.05)
    stop.set()
    worker.join(timeout=2.0)
    assert [payload["domain"] for _, payload in events] == ["evil.test", "promo.xyz"]
    assert all(event_type == "dns.anomaly" for event_type, _ in events)
    assert calls["n"] >= 3
