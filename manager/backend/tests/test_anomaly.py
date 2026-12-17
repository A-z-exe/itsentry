"""Anomaly detection tests: engines with synthetic data and DB-backed scanning."""

from __future__ import annotations

import random
from datetime import datetime, timedelta

import pytest

from app.core.config import Settings
from app.engines.anomaly import (
    FEATURE_NAMES,
    _average_path_length,
    detect_anomaly,
    extract_features,
    iforest_detect,
    zscore_detect,
)
from app.models.agent import Agent
from app.models.alert import Alert
from app.models.anomaly import Anomaly
from app.models.event import Event
from app.services.anomaly_service import (
    ANOMALY_ALERT_CATEGORY,
    ANOMALY_ALERT_SEVERITY,
    list_anomaly_rows,
    scan_anomalies,
)


def _sample(
    sent: int = 1000,
    recv: int = 2000,
    conns: int = 10,
    ports: int = 3,
) -> dict:
    return {
        "bytes_sent_delta": sent,
        "bytes_recv_delta": recv,
        "total_conns": conns,
        "listening_ports": list(range(ports)),
    }


def _noisy_baseline(count: int, seed: int = 7) -> list[dict]:
    """Synthetic stable host baseline with deterministic gaussian noise."""
    rng = random.Random(seed)
    rows = []
    for _ in range(count):
        rows.append(
            _sample(
                sent=max(100, int(1000 + rng.gauss(0, 50))),
                recv=max(100, int(2000 + rng.gauss(0, 80))),
                conns=max(1, int(10 + rng.gauss(0, 1.4))),
                ports=3,
            )
        )
    return rows


def _baseline(count: int = 30) -> list[dict]:
    return _noisy_baseline(count)


# --------------------------------------------------------------------------- features
def test_extract_features_handles_lists_and_bad_values():
    features = extract_features(_sample(1500, 2500, 12, 4))
    assert features == {
        "bytes_sent_delta": 1500.0,
        "bytes_recv_delta": 2500.0,
        "total_conns": 12.0,
        "listening_ports": 4.0,
    }
    assert tuple(features) == FEATURE_NAMES
    weird = extract_features(
        {
            "bytes_sent_delta": -50,
            "bytes_recv_delta": "oops",
            "total_conns": float("nan"),
            "listening_ports": 7,
        }
    )
    assert weird == {
        "bytes_sent_delta": 0.0,
        "bytes_recv_delta": 0.0,
        "total_conns": 0.0,
        "listening_ports": 7.0,
    }
    assert (
        extract_features(
            {"bytes_sent_delta": True, "listening_ports": (1, 2, 3)}  # set-like counts
        )["listening_ports"]
        == 3.0
    )
    assert extract_features(None)["bytes_sent_delta"] == 0.0


# --------------------------------------------------------------------------- z-score
def test_zscore_flags_large_exfiltration_and_keeps_normal_sample():
    baseline = _baseline()
    normal = zscore_detect(_sample(1005, 1990, 11, 3), baseline)
    assert normal.is_anomaly is False
    assert normal.method == "zscore"
    assert normal.reasons == []
    assert normal.score < 2.0

    spike = zscore_detect(_sample(sent=500_000), baseline)
    assert spike.is_anomaly is True
    assert spike.score > 100
    assert any("bytes_sent_delta" in reason and "above" in reason for reason in spike.reasons)
    assert any("z=" in reason for reason in spike.reasons)


def test_zscore_reports_below_direction_and_multiple_features():
    baseline = _baseline()
    result = zscore_detect(_sample(sent=1, recv=1, conns=11, ports=3), baseline, threshold=3.5)
    assert result.is_anomaly is True
    assert len(result.reasons) == 2
    assert all("below" in reason for reason in result.reasons)


def test_zscore_with_constant_baseline_uses_std_floor():
    baseline = [_sample() for _ in range(10)]
    same = zscore_detect(_sample(), baseline)
    assert same.is_anomaly is False
    assert same.score == 0.0
    changed = zscore_detect(_sample(sent=1006), baseline)
    assert changed.is_anomaly is True
    assert changed.score == 6.0
    tiny = zscore_detect(_sample(sent=1002), baseline, threshold=3.5)
    assert tiny.is_anomaly is False


def test_zscore_empty_baseline_raises():
    with pytest.raises(ValueError, match="baseline"):
        zscore_detect(_sample(), [])


# --------------------------------------------------------------------------- isolation forest
def test_iforest_scores_outlier_higher_than_normal_point():
    baseline = _baseline(40)
    normal = iforest_detect(_sample(1000, 2010, 10, 3), baseline)
    outlier = iforest_detect(_sample(sent=900_000, recv=800_000, conns=500, ports=200), baseline)
    assert normal.method == "isolation_forest"
    assert outlier.score > normal.score
    assert outlier.is_anomaly is True
    assert outlier.reasons and "isolation_forest score" in outlier.reasons[0]
    assert 0.0 <= normal.score <= 1.0
    assert 0.0 <= outlier.score <= 1.0


def test_iforest_is_deterministic_with_seed():
    baseline = _baseline(25)
    probe = _sample(sent=300_000, conns=80)
    first = iforest_detect(probe, baseline)
    second = iforest_detect(probe, baseline)
    assert first.score == second.score
    assert first.reasons == second.reasons
    other = iforest_detect(probe, baseline, seed=7, n_estimators=20)
    assert 0.0 <= other.score <= 1.0


def test_iforest_constant_baseline_and_empty_baseline():
    baseline = [_sample() for _ in range(8)]
    constant = iforest_detect(_sample(sent=1_000_000), baseline)
    assert constant.is_anomaly is False
    assert constant.score == 0.5
    single = iforest_detect(_sample(sent=5), [_sample()])
    assert single.score == 0.0
    assert _average_path_length(1) == 0.0
    assert _average_path_length(2) == 1.0
    with pytest.raises(ValueError, match="baseline"):
        iforest_detect(_sample(), [])


def test_iforest_caps_large_baseline_subsampling():
    baseline = _baseline(120)
    result = iforest_detect(_sample(sent=600_000), baseline, n_estimators=10)
    assert result.is_anomaly is True


# --------------------------------------------------------------------------- hybrid dispatch
def test_detect_anomaly_supports_all_methods_and_hybrid_combines_reasons():
    baseline = _baseline()
    severe = _sample(sent=800_000, recv=900_000, conns=400, ports=150)
    z_result = detect_anomaly(severe, baseline, method="zscore")
    if_result = detect_anomaly(severe, baseline, method="isolation_forest")
    hybrid = detect_anomaly(severe, baseline, method="hybrid")
    assert z_result.method == "zscore"
    assert if_result.method == "isolation_forest"
    assert hybrid.method == "hybrid"
    assert hybrid.is_anomaly is True
    assert hybrid.score == max(z_result.score, round(if_result.score * (3.5 / 0.6), 6))
    if if_result.is_anomaly:
        assert any("isolation_forest" in reason for reason in hybrid.reasons)
    assert any("bytes_sent_delta" in reason for reason in hybrid.reasons)

    normal = detect_anomaly(_sample(1000, 2010, 10, 3), baseline, method="Hybrid")
    assert normal.is_anomaly is False


def test_detect_anomaly_rejects_unknown_method():
    with pytest.raises(ValueError, match="unknown anomaly method"):
        detect_anomaly(_sample(), _baseline(5), method="magic")


# --------------------------------------------------------------------------- service
class FakeNotifier:
    def __init__(self, status: str = "dry_run") -> None:
        self.status = status
        self.alerts: list[Alert] = []

    async def send_alert(self, alert: Alert) -> str:
        self.alerts.append(alert)
        return self.status


def _seed_host(db, host_id: str = "PC-1", count: int = 16, tail: dict | None = None):
    db.add(Agent(id=host_id, machine=host_id, os="linux", os_ver="6", ip="10.0.0.1"))
    start = datetime(2026, 12, 16, 10, 0, 0)
    events = []
    for index, payload in enumerate(_noisy_baseline(count, seed=1)):
        events.append(
            Event(
                ts=start + timedelta(minutes=index),
                host_id=host_id,
                type="network.sample",
                user="ali",
                payload=payload,
            )
        )
    if tail is not None:
        events.append(
            Event(
                ts=start + timedelta(minutes=count),
                host_id=host_id,
                type="network.sample",
                user="ali",
                payload=tail,
            )
        )
    db.add_all(events)
    db.commit()
    return events


def _cfg(**overrides) -> Settings:
    values = {
        "anomaly_enabled": True,
        "anomaly_method": "hybrid",
        "anomaly_min_samples": 10,
        "anomaly_zscore_threshold": 3.5,
        "anomaly_lookback_hours": 24,
        "anomaly_max_samples": 500,
        "anomaly_baseline_max": 200,
    }
    values.update(overrides)
    return Settings(**values)


@pytest.mark.asyncio
async def test_scan_creates_anomaly_alert_and_is_idempotent(db_session):
    tail = _sample(sent=900_000, recv=50_000, conns=300, ports=3)
    events = _seed_host(db_session, count=15, tail=tail)
    notifier = FakeNotifier()
    now = datetime(2026, 12, 16, 12, 0, 0)
    summary = await scan_anomalies(db_session, settings=_cfg(), notifier=notifier, now=now)
    assert summary.hosts_scanned == 1
    assert summary.scanned_events == 6  # 16 samples - 10 baseline
    assert summary.anomalies_created == 1
    assert summary.alerts_created == 1

    anomalies, total = list_anomaly_rows(db_session)
    assert total == 1
    anomaly = anomalies[0]
    assert anomaly.host_id == "PC-1"
    assert anomaly.event_id == events[-1].id
    assert anomaly.method == "hybrid"
    assert anomaly.score > 3.5
    assert anomaly.features["bytes_sent_delta"] == 900_000.0
    assert any("bytes_sent_delta" in reason for reason in anomaly.reasons)
    assert anomaly.alert_id is not None

    alert = db_session.get(Alert, anomaly.alert_id)
    assert alert is not None
    assert alert.category == ANOMALY_ALERT_CATEGORY
    assert alert.severity == ANOMALY_ALERT_SEVERITY
    assert alert.host_id == "PC-1"
    assert alert.ts == events[-1].ts
    assert alert.ai_summary is None
    assert alert.notification_status == "dry_run"
    assert alert.detail["anomaly_id"] == anomaly.id
    assert alert.detail["event_id"] == events[-1].id
    assert alert.detail["rule_id"] == "ai-traffic-anomaly"
    assert alert.detail["features"]["total_conns"] == 300.0
    assert alert.detail["reasons"] == anomaly.reasons
    assert len(notifier.alerts) == 1
    assert notifier.alerts[0].id == alert.id

    # Second scan: nothing new, no duplicate rows or alerts.
    again = await scan_anomalies(db_session, settings=_cfg(), notifier=notifier, now=now)
    assert again.anomalies_created == 0
    assert again.alerts_created == 0
    # The already-recorded anomaly event is skipped; the rest are re-scored cleanly.
    assert again.scanned_events == 5
    assert len(notifier.alerts) == 1
    _, total_after = list_anomaly_rows(db_session)
    assert total_after == 1


@pytest.mark.asyncio
async def test_scan_skips_host_with_only_baseline_and_works_without_notifier(db_session):
    _seed_host(db_session, host_id="PC-2", count=12)
    summary = await scan_anomalies(db_session, settings=_cfg(), notifier=None)
    assert summary.hosts_scanned == 1
    assert summary.scanned_events == 2
    assert summary.anomalies_created == 0
    empty = await scan_anomalies(db_session, settings=_cfg())
    assert empty.anomalies_created == 0


@pytest.mark.asyncio
async def test_scan_ignores_other_event_types_and_unknown_hosts(db_session):
    db_session.add(
        Event(
            ts=datetime(2026, 12, 16, 10, 0),
            host_id="PC-X",
            type="process.snapshot",
            payload=_sample(sent=999_999),
        )
    )
    db_session.commit()
    summary = await scan_anomalies(db_session, settings=_cfg())
    assert summary.hosts_scanned == 0
    assert summary.anomalies_created == 0


@pytest.mark.asyncio
async def test_scan_anomalous_samples_do_not_pollute_baseline(db_session):
    """Two consecutive identical spikes: the second is scored against baseline only."""
    db_session.add(Agent(id="PC-3", machine="PC-3", os="linux", os_ver="6", ip="10.0.0.3"))
    start = datetime(2026, 12, 16, 10, 0)
    events = [
        Event(
            ts=start + timedelta(minutes=index),
            host_id="PC-3",
            type="network.sample",
            payload=payload,
        )
        for index, payload in enumerate(_noisy_baseline(10, seed=13))
    ]
    events.append(
        Event(
            ts=start + timedelta(minutes=10),
            host_id="PC-3",
            type="network.sample",
            payload=_sample(sent=750_000, conns=200),
        )
    )
    events.append(
        Event(
            ts=start + timedelta(minutes=11),
            host_id="PC-3",
            type="network.sample",
            payload=_sample(sent=760_000, conns=210),
        )
    )
    db_session.add_all(events)
    db_session.commit()
    summary = await scan_anomalies(db_session, settings=_cfg(), notifier=None)
    assert summary.anomalies_created == 2
    rows, total = list_anomaly_rows(db_session)
    assert total == 2
    assert rows[0].event_id == events[-1].id


@pytest.mark.asyncio
async def test_scan_respects_lookback_window(db_session):
    db_session.add(Agent(id="PC-4", machine="PC-4", os="linux", os_ver="6", ip="10.0.0.4"))
    start = datetime(2026, 12, 1, 10, 0)
    old_events = [
        Event(
            ts=start + timedelta(minutes=index),
            host_id="PC-4",
            type="network.sample",
            payload=_sample(),
        )
        for index in range(10)
    ]
    latest = Event(
        ts=datetime(2026, 12, 16, 10, 0),
        host_id="PC-4",
        type="network.sample",
        payload=_sample(sent=10_000_000),
    )
    db_session.add_all([*old_events, latest])
    db_session.commit()
    summary = await scan_anomalies(
        db_session, settings=_cfg(anomaly_lookback_hours=24), notifier=None
    )
    # Only the latest sample is within the window: no baseline, so nothing scored.
    assert summary.scanned_events == 0
    assert summary.anomalies_created == 0


def test_list_anomaly_rows_filters_and_paginates(db_session):
    db_session.add(Agent(id="PC-1", machine="PC-1", os="linux", os_ver="6", ip="10.0.0.1"))
    events = [
        Event(
            ts=datetime(2026, 12, 16, 10, index),
            host_id="PC-1",
            type="network.sample",
            payload=_sample(),
        )
        for index in range(3)
    ]
    db_session.add_all(events)
    db_session.flush()
    for index, event in enumerate(events):
        db_session.add(
            Anomaly(
                event_id=event.id,
                host_id="PC-1" if index < 2 else "PC-2",
                ts=event.ts,
                detected_at=event.ts,
                method="zscore",
                score=4.0 + index,
                features={"bytes_sent_delta": 1.0},
                reasons=["r"],
                alert_id=f"ALT-{index}",
            )
        )
    db_session.commit()
    rows, total = list_anomaly_rows(db_session, host_id="PC-1")
    assert total == 2
    assert [row.score for row in rows] == [5.0, 4.0]
    page, page_total = list_anomaly_rows(db_session, limit=1, offset=1)
    assert page_total == 3
    assert len(page) == 1
    filtered, filtered_total = list_anomaly_rows(db_session, alert_id="ALT-2")
    assert filtered_total == 1
    assert filtered[0].event_id == events[2].id
