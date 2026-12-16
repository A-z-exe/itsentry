"""Pure unit tests for the Phase 1 alert engine."""

from datetime import datetime, timedelta

from app.core.config import Settings
from app.engines.alert_engine import (
    AlertEngine,
    _sanitize_detail,
    build_engine_from_settings,
    make_alert_id,
)

T0 = datetime(2026, 12, 16, 9, 0, 0)


def test_make_alert_id_format():
    alert_id = make_alert_id(T0)
    prefix, date_part, rand = alert_id.split("-")
    assert prefix == "ALT"
    assert date_part == "20261216"
    assert len(rand) == 6 and rand == rand.upper()


def test_unknown_event_returns_none():
    engine = AlertEngine()
    assert engine.evaluate(host_id="PC-1", event_type="network.sample", payload={}) is None
    assert engine.evaluate(host_id="PC-1", event_type="process.snapshot", payload={}) is None


def test_immediate_rule_mapping():
    engine = AlertEngine(clock=lambda: T0)
    cases = [
        ("process.suspicious", "SUSPICIOUS_PROC", "medium"),
        ("fim.event", "FIM_VIOLATION", "high"),
        ("honeypot.touch", "HONEYPOT_TOUCHED", "critical"),
        ("policy.violation", "PANEL_ACCESS_ATTEMPT", "critical"),
    ]
    for event_type, category, severity in cases:
        engine.reset()
        draft = engine.evaluate(
            host_id="PC-1",
            event_type=event_type,
            payload={"username": "CORP\\sara", "path": "/etc/shadow"},
        )
        assert draft is not None
        assert draft.category == category
        assert draft.severity == severity
        assert draft.host_id == "PC-1"
        assert draft.user == "CORP\\sara"
        assert draft.ts == T0
        assert draft.detail["path"] == "/etc/shadow"


def test_cooldown_per_host_and_category():
    engine = AlertEngine(cooldown_sec=60, clock=lambda: T0)
    first = engine.evaluate(host_id="PC-1", event_type="fim.event", payload={}, ts=T0)
    assert first is not None
    assert engine.evaluate(host_id="PC-1", event_type="fim.event", payload={}, ts=T0) is None
    # Different category on same host is allowed
    other_category = engine.evaluate(host_id="PC-1", event_type="honeypot.touch", payload={}, ts=T0)
    assert other_category is not None
    # Different host is allowed
    other_host = engine.evaluate(host_id="PC-2", event_type="fim.event", payload={}, ts=T0)
    assert other_host is not None
    # After the cooldown elapses the alert fires again
    later = T0 + timedelta(seconds=61)
    after = engine.evaluate(host_id="PC-1", event_type="fim.event", payload={}, ts=later)
    assert after is not None
    # Out-of-order timestamps never lock the category forever
    assert engine.evaluate(host_id="PC-1", event_type="fim.event", payload={}, ts=T0) is not None
    assert engine.evaluate(host_id="PC-1", event_type="fim.event", payload={}, ts=T0) is None


def test_traffic_spike_accumulates_within_window():
    engine = AlertEngine(traffic_spike_mb_min=1, traffic_window_sec=60, clock=lambda: T0)
    mb = 1024 * 1024
    assert (
        engine.evaluate(
            host_id="PC-1",
            event_type="network.sample",
            payload={"bytes_sent_delta": mb // 2},
            ts=T0,
        )
        is None
    )
    draft = engine.evaluate(
        host_id="PC-1",
        event_type="network.sample",
        payload={"bytes_sent_delta": mb // 2},
        user="ali",
        ts=T0 + timedelta(seconds=10),
    )
    assert draft is not None
    assert draft.category == "TRAFFIC_SPIKE"
    assert draft.severity == "warning"
    assert draft.detail == {
        "window_sec": 60,
        "total_bytes": mb,
        "threshold_mb": 1.0,
        "samples": 2,
        "operator": "gte",
        "rule_id": "traffic-spike",
        "rule_name": "جهش ترافیک خروجی",
    }
    assert draft.user == "ali"
    # Cooldown suppresses a second alert immediately
    assert (
        engine.evaluate(
            host_id="PC-1",
            event_type="network.sample",
            payload={"bytes_sent_delta": 5 * mb},
            ts=T0 + timedelta(seconds=20),
        )
        is None
    )


def test_traffic_samples_outside_window_are_dropped():
    engine = AlertEngine(traffic_spike_mb_min=1, traffic_window_sec=60, clock=lambda: T0)
    mb = 1024 * 1024
    assert (
        engine.evaluate(
            host_id="PC-1",
            event_type="network.sample",
            payload={"bytes_sent_delta": 0.8 * mb},
            ts=T0,
        )
        is None
    )
    # 61 seconds later the old sample has expired, so 0.8 MB again is still below 1 MB.
    draft = engine.evaluate(
        host_id="PC-1",
        event_type="network.sample",
        payload={"bytes_sent_delta": 0.8 * mb},
        ts=T0 + timedelta(seconds=61),
    )
    assert draft is None
    assert (
        engine.evaluate(
            host_id="PC-1",
            event_type="network.sample",
            payload={"bytes_sent_delta": 0.3 * mb},
            ts=T0 + timedelta(seconds=62),
        )
        is not None
    )


def test_traffic_ignores_negative_and_invalid_values():
    engine = AlertEngine(traffic_spike_mb_min=1, traffic_window_sec=60)
    assert (
        engine.evaluate(
            host_id="PC-1", event_type="network.sample", payload={"bytes_sent_delta": -100}, ts=T0
        )
        is None
    )
    assert (
        engine.evaluate(
            host_id="PC-1", event_type="network.sample", payload={"bytes_sent_delta": "oops"}, ts=T0
        )
        is None
    )
    assert engine.evaluate(host_id="PC-1", event_type="network.sample", payload={}, ts=T0) is None


def test_traffic_windows_are_per_host():
    engine = AlertEngine(traffic_spike_mb_min=1, traffic_window_sec=60)
    mb = 1024 * 1024
    engine.evaluate(
        host_id="PC-1", event_type="network.sample", payload={"bytes_sent_delta": 0.7 * mb}, ts=T0
    )
    assert (
        engine.evaluate(
            host_id="PC-2",
            event_type="network.sample",
            payload={"bytes_sent_delta": 0.7 * mb},
            ts=T0,
        )
        is None
    )


def test_traffic_out_of_order_samples_do_not_retrigger():
    engine = AlertEngine(traffic_spike_mb_min=1, traffic_window_sec=60, clock=lambda: T0)
    mb = 1024 * 1024
    first = engine.evaluate(
        host_id="PC-1", event_type="network.sample", payload={"bytes_sent_delta": 1.2 * mb}, ts=T0
    )
    assert first is not None
    # A late sample from 10 minutes ago must neither alert on the newer traffic
    # nor disturb the current window.
    late = engine.evaluate(
        host_id="PC-1",
        event_type="network.sample",
        payload={"bytes_sent_delta": 0},
        ts=T0 - timedelta(minutes=10),
    )
    assert late is None
    # Another sample at T0+10s picks up the still-open 60s window but cooldown suppresses.
    assert (
        engine.evaluate(
            host_id="PC-1",
            event_type="network.sample",
            payload={"bytes_sent_delta": 0.1 * mb},
            ts=T0 + timedelta(seconds=10),
        )
        is None
    )
    # After cooldown the accumulated samples inside the window fire the alert.
    later = engine.evaluate(
        host_id="PC-1",
        event_type="network.sample",
        payload={"bytes_sent_delta": 1.0 * mb},
        ts=T0 + timedelta(seconds=70),
    )
    assert later is not None
    assert later.detail["samples"] == 2


def test_sanitize_detail_truncates_large_values():
    clean = _sanitize_detail({"long": "a" * 5000, "nested": {"k": "b" * 5000}, "n": 3})
    assert len(clean["long"]) == 1001 and clean["long"].endswith("…")
    assert len(clean["nested"]) == 1001 and clean["nested"].endswith("…")
    assert clean["n"] == 3


def test_extract_user_from_payload_variants():
    engine = AlertEngine(clock=lambda: T0)
    draft = engine.evaluate(
        host_id="PC-1", event_type="fim.event", payload={"user": "  bob  "}, ts=T0
    )
    assert draft is not None and draft.user == "bob"
    engine.reset()
    draft2 = engine.evaluate(host_id="PC-1", event_type="fim.event", payload={"user": "  "}, ts=T0)
    assert draft2 is not None and draft2.user is None


def test_build_engine_from_settings():
    settings = Settings(
        traffic_spike_mb_min=42,
        traffic_window_sec=30,
        alert_cooldown_sec=15,
    )
    engine = build_engine_from_settings(settings)
    assert engine.traffic_spike_mb_min == 42.0
    assert engine.traffic_window_sec == 30
    assert engine.cooldown_sec == 15
