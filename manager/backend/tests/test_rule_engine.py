"""Unit tests for the Phase 2 configurable rule engine (YAML/JSON + matcher)."""

from __future__ import annotations

from datetime import datetime, timedelta

import pytest
from pydantic import ValidationError

from app.engines.alert_engine import AlertEngine
from app.engines.rule_engine import RuleEngine, build_rule_engine_from_settings
from app.engines.rule_models import (
    RuleCondition,
    RuleDefinition,
    dump_rules_document,
    load_default_rules,
    parse_rules_document,
)

T0 = datetime(2026, 12, 17, 10, 0, 0)


def make_rule(**overrides) -> RuleDefinition:
    data = {
        "id": "test-rule",
        "name": "Test Rule",
        "event_type": "test.event",
        "category": "TEST_CATEGORY",
        "severity": "high",
        "conditions": [{"field": "path", "operator": "contains", "value": "/etc"}],
    }
    data.update(overrides)
    return RuleDefinition.model_validate(data)


def make_threshold(**overrides) -> RuleDefinition:
    data = {
        "id": "test-threshold",
        "name": "Threshold",
        "kind": "threshold",
        "event_type": "test.event",
        "category": "TEST_THRESHOLD",
        "severity": "high",
        "aggregate": "distinct",
        "field": "port",
        "group_by": "source_ip",
        "operator": "gt",
        "threshold": 10,
        "window_sec": 5,
    }
    data.update(overrides)
    return RuleDefinition.model_validate(data)


# --------------------------------------------------------------------- models
def test_default_rules_are_loaded_and_cover_phase2_detections():
    rules = load_default_rules()
    by_id = {rule.id: rule for rule in rules}
    assert {
        "sensitive-file-change",
        "file-integrity-change",
        "suspicious-process",
        "honeypot-touch",
        "panel-access-attempt",
        "port-scan",
        "traffic-spike",
    } <= set(by_id)
    assert by_id["sensitive-file-change"].severity == "critical"
    assert by_id["honeypot-touch"].category == "HONEYPOT_TOUCHED"
    assert by_id["port-scan"].aggregate == "distinct"
    assert by_id["port-scan"].effective_threshold == 10
    assert by_id["port-scan"].window_sec == 5
    assert by_id["traffic-spike"].effective_threshold == 100 * 1024 * 1024


def test_default_rules_traffic_override():
    rules = {r.id: r for r in load_default_rules(traffic_spike_mb_min=5, traffic_window_sec=30)}
    assert rules["traffic-spike"].threshold_mb == 5.0
    assert rules["traffic-spike"].window_sec == 30


def test_parse_yaml_and_json_documents_roundtrip():
    rule = make_rule()
    for fmt in ("yaml", "json"):
        text = dump_rules_document([rule], fmt=fmt)
        parsed = parse_rules_document(text, fmt=fmt)
        assert [r.id for r in parsed] == ["test-rule"]
        assert parsed[0].conditions[0].operator == "contains"


def test_parse_auto_detects_json_flow_documents():
    parsed = parse_rules_document(
        '{"rules": [{"id": "r1", "name": "R", '
        '"event_type": "a.bb", "category": "CAT", "severity": "low"}]}'
    )
    assert parsed[0].id == "r1"


def test_parse_bare_list_and_invalid_documents():
    bare = parse_rules_document(
        "- id: r1\n  name: R\n  event_type: a.bb\n  category: CAT\n  severity: low\n"
    )
    assert len(bare) == 1
    with pytest.raises(ValueError):
        parse_rules_document("   ")
    with pytest.raises(ValueError):
        parse_rules_document("rules: not-a-list")
    with pytest.raises(ValueError):
        parse_rules_document("rules: []", fmt="xml")
    with pytest.raises(ValueError):
        parse_rules_document("not: [valid")


def test_parse_rejects_duplicate_ids():
    doc = """
rules:
  - {id: dup, name: A, event_type: a.bb, category: CAT, severity: low}
  - {id: dup, name: B, event_type: a.bb, category: CAT, severity: low}
"""
    with pytest.raises(ValueError, match="duplicate rule id: dup"):
        parse_rules_document(doc)


def test_rule_definition_validation_errors():
    with pytest.raises(ValidationError):
        make_rule(id="Bad ID")
    with pytest.raises(ValidationError):
        make_rule(event_type="NoDot")
    with pytest.raises(ValidationError):
        make_rule(category="lowercase")
    with pytest.raises(ValidationError):
        make_rule(severity="extreme")
    with pytest.raises(ValidationError):
        make_rule(unknown_field=1)
    with pytest.raises(ValidationError):
        make_rule(conditions=[{"field": "x", "operator": "regex", "value": "[unclosed"}])
    with pytest.raises(ValidationError):
        make_rule(conditions=[{"field": "x", "operator": "gt", "value": "not-a-number"}])
    with pytest.raises(ValidationError):
        make_rule(conditions=[{"field": "x", "operator": "in", "value": []}])
    with pytest.raises(ValidationError):
        make_rule(conditions=[{"field": "x", "operator": "equals"}])
    with pytest.raises(ValidationError):
        make_rule(kind="threshold", aggregate="count")
    with pytest.raises(ValidationError):
        make_rule(kind="threshold")  # match-only fields rejected when kind=match


def test_threshold_validation_requires_fields():
    with pytest.raises(ValidationError):
        make_threshold(aggregate=None)
    with pytest.raises(ValidationError):
        make_threshold(operator=None)
    with pytest.raises(ValidationError):
        make_threshold(window_sec=None)
    with pytest.raises(ValidationError):
        make_threshold(aggregate="sum", threshold=None, threshold_mb=None)
    with pytest.raises(ValidationError):
        make_threshold(aggregate="distinct", field=None)
    with pytest.raises(ValidationError):
        make_threshold(threshold=0)


# ------------------------------------------------------------------ conditions
@pytest.mark.parametrize(
    ("condition", "payload", "expected"),
    [
        (
            {"field": "name", "operator": "equals", "value": "PowerShell"},
            {"name": "powershell"},
            True,
        ),
        (
            {"field": "name", "operator": "equals", "value": "PowerShell", "case_sensitive": True},
            {"name": "powershell"},
            False,
        ),
        ({"field": "path", "operator": "not_equals", "value": "/tmp/x"}, {"path": "/etc/x"}, True),
        (
            {"field": "path", "operator": "startswith", "value": "/ETC/"},
            {"path": "/etc/passwd"},
            True,
        ),
        ({"field": "path", "operator": "endswith", "value": ".sh"}, {"path": "/x/a.SH"}, True),
        (
            {"field": "cmd", "operator": "contains", "value": "mimikatz"},
            {"cmd": "run MIMIKATZ"},
            True,
        ),
        ({"field": "cmd", "operator": "not_contains", "value": "zzz"}, {"cmd": "abc"}, True),
        (
            {"field": "tags", "operator": "contains", "value": "evil"},
            {"tags": ["Good", "EVIL"]},
            True,
        ),
        ({"field": "tags", "operator": "not_contains", "value": "evil"}, {"tags": ["good"]}, True),
        (
            {"field": "cmd", "operator": "regex", "value": r"cmd\.exe\s+/c"},
            {"cmd": "CMD.EXE /c whoami"},
            True,
        ),
        ({"field": "level", "operator": "in", "value": ["a", "b"]}, {"level": "B"}, True),
        ({"field": "level", "operator": "not_in", "value": ["a", "b"]}, {"level": "c"}, True),
        ({"field": "port", "operator": "gt", "value": 1024}, {"port": "3389"}, True),
        ({"field": "port", "operator": "gte", "value": 22}, {"port": 22}, True),
        ({"field": "port", "operator": "lt", "value": 22}, {"port": 21}, True),
        ({"field": "port", "operator": "lte", "value": 22}, {"port": 22}, True),
        ({"field": "port", "operator": "gt", "value": 22}, {"port": "n/a"}, False),
        ({"field": "extra", "operator": "exists"}, {"extra": {"k": 1}}, True),
        ({"field": "extra", "operator": "exists"}, {"extra": None}, False),
        ({"field": "extra", "operator": "not_exists"}, {}, True),
        (
            {"field": "nested.deep.key", "operator": "equals", "value": 1},
            {"nested": {"deep": {"key": 1}}},
            True,
        ),
        ({"field": "nested.missing", "operator": "equals", "value": 1}, {"nested": {}}, False),
        ({"field": "a.b", "operator": "equals", "value": "flat"}, {"a.b": "flat"}, True),
        ({"field": "missing", "operator": "not_equals", "value": "x"}, {}, True),
        ({"field": "missing", "operator": "contains", "value": "x"}, {}, False),
        ({"field": "cmd", "operator": "regex", "value": "x"}, {"cmd": None}, False),
        ({"field": "flag", "operator": "equals", "value": True}, {"flag": 1}, False),
    ],
)
def test_condition_operators(condition, payload, expected):
    assert RuleCondition.model_validate(condition).operator is not None
    assert (
        True
        if RuleEngine([make_rule(conditions=[condition])]).evaluate(
            host_id="h", event_type="test.event", payload=payload, ts=T0
        )
        else False
    ) is expected


def test_regex_condition_case_sensitive_flag():
    cond = RuleCondition(field="cmd", operator="regex", value="ABC", case_sensitive=True)
    assert not RuleEngine([make_rule(conditions=[cond.model_dump()])]).evaluate(
        host_id="h", event_type="test.event", payload={"cmd": "abc"}, ts=T0
    )


# ----------------------------------------------------------------------- engine
def test_engine_priority_order_and_event_filter():
    low = make_rule(id="low-rule", priority=1, category="LOW_CAT")
    high = make_rule(id="high-rule", priority=10, category="HIGH_CAT")
    disabled = make_rule(id="off-rule", priority=99, enabled=False)
    engine = RuleEngine([low, disabled, high])
    assert [rule.id for rule in engine.rules] == ["off-rule", "high-rule", "low-rule"]
    hits = engine.evaluate(
        host_id="PC-1", event_type="test.event", payload={"path": "/etc/passwd"}, ts=T0
    )
    assert [hit.rule.id for hit in hits] == ["high-rule", "low-rule"]
    assert (
        engine.evaluate(
            host_id="PC-1", event_type="other.event", payload={"path": "/etc/passwd"}, ts=T0
        )
        == []
    )
    assert engine.evaluate(host_id="PC-1", event_type="test.event", ts=T0) == []


def test_engine_replace_rules_and_reset_clears_windows():
    rule = make_threshold()
    engine = RuleEngine([rule])
    for port in range(1, 11):
        assert (
            engine.evaluate(
                host_id="h",
                event_type="test.event",
                payload={"port": port, "source_ip": "1.1.1.1"},
                ts=T0,
            )
            == []
        )
    engine.reset()
    assert (
        engine.evaluate(
            host_id="h",
            event_type="test.event",
            payload={"port": 11, "source_ip": "1.1.1.1"},
            ts=T0,
        )
        == []
    )
    engine.replace_rules([])
    assert engine.rules == ()


def test_distinct_threshold_port_scan():
    engine = RuleEngine([make_threshold()])
    for port in range(1, 11):
        hits = engine.evaluate(
            host_id="PC-1",
            event_type="test.event",
            payload={"port": port, "source_ip": "10.0.0.5"},
            ts=T0 + timedelta(milliseconds=100 * port),
        )
        assert hits == []
    # Duplicate port does not increase the distinct count.
    assert (
        engine.evaluate(
            host_id="PC-1",
            event_type="test.event",
            payload={"port": 1, "source_ip": "10.0.0.5"},
            ts=T0 + timedelta(seconds=1),
        )
        == []
    )
    hits = engine.evaluate(
        host_id="PC-1",
        event_type="test.event",
        payload={"port": 11, "source_ip": "10.0.0.5"},
        ts=T0 + timedelta(seconds=1, milliseconds=100),
    )
    assert len(hits) == 1
    detail = hits[0].detail
    assert detail["distinct_count"] == 11
    assert detail["threshold"] == 10
    assert detail["window_sec"] == 5
    assert detail["group"] == "10.0.0.5"
    assert detail["group_by"] == "source_ip"
    assert detail["values"] == sorted(range(1, 12), key=str)
    assert detail["operator"] == "gt"


def test_distinct_threshold_respects_window_and_group():
    engine = RuleEngine([make_threshold()])
    for port in range(1, 11):
        engine.evaluate(
            host_id="PC-1", event_type="test.event", payload={"port": port, "source_ip": "A"}, ts=T0
        )
        engine.evaluate(
            host_id="PC-1", event_type="test.event", payload={"port": port, "source_ip": "B"}, ts=T0
        )
    # Different group is independent.
    hits = engine.evaluate(
        host_id="PC-1", event_type="test.event", payload={"port": 99, "source_ip": "C"}, ts=T0
    )
    assert hits == []
    # After the 5s window expires the old samples are dropped.
    later = T0 + timedelta(seconds=6)
    assert (
        engine.evaluate(
            host_id="PC-1",
            event_type="test.event",
            payload={"port": 50, "source_ip": "A"},
            ts=later,
        )
        == []
    )
    # A single event with missing aggregate field is ignored.
    assert (
        engine.evaluate(
            host_id="PC-1", event_type="test.event", payload={"source_ip": "A"}, ts=later
        )
        == []
    )


def test_distinct_threshold_missing_group_and_nested_field():
    rule = make_threshold(
        id="nested", field="conn.port", group_by=None, threshold=2, operator="gte"
    )
    engine = RuleEngine([rule])
    assert (
        engine.evaluate(host_id="h", event_type="test.event", payload={"conn": {"port": 1}}, ts=T0)
        == []
    )
    hits = engine.evaluate(
        host_id="h", event_type="test.event", payload={"conn": {"port": 2}}, ts=T0
    )
    assert len(hits) == 1
    assert "group" not in hits[0].detail
    assert hits[0].detail["distinct_count"] == 2
    # Unhashable values are keyed deterministically.
    rule2 = make_threshold(id="unhashable", field="v", threshold=2, operator="gte")
    engine2 = RuleEngine([rule2])
    assert (
        engine2.evaluate(host_id="h", event_type="test.event", payload={"v": {"a": [1, 2]}}, ts=T0)
        == []
    )
    # An out-of-order event older than the current window is sorted in and later expires.
    assert (
        engine2.evaluate(
            host_id="h",
            event_type="test.event",
            payload={"v": {"b": 3}},
            ts=T0 - timedelta(seconds=10),
        )
        == []
    )
    hits2 = engine2.evaluate(host_id="h", event_type="test.event", payload={"v": {"c": 4}}, ts=T0)
    assert hits2[0].detail["distinct_count"] == 2
    assert hits2[0].detail["samples"] == 2


def test_count_threshold():
    rule = make_threshold(
        id="count-rule", aggregate="count", field=None, operator="gte", threshold=3, group_by=None
    )
    engine = RuleEngine([rule])
    assert engine.evaluate(host_id="h", event_type="test.event", payload={}, ts=T0) == []
    assert engine.evaluate(host_id="h", event_type="test.event", payload={}, ts=T0) == []
    hits = engine.evaluate(host_id="h", event_type="test.event", payload={}, ts=T0)
    assert hits[0].detail["count"] == 3
    assert hits[0].detail["threshold"] == 3.0
    assert "group" not in hits[0].detail


def test_sum_threshold_bytes_and_mb():
    rule = make_threshold(
        id="sum-rule",
        aggregate="sum",
        field="bytes",
        group_by=None,
        operator="gte",
        threshold_mb=1.0,
        window_sec=60,
    )
    engine = RuleEngine([rule])
    mb = 1024 * 1024
    assert (
        engine.evaluate(host_id="h", event_type="test.event", payload={"bytes": 0.6 * mb}, ts=T0)
        == []
    )
    # Negative samples are clamped to zero; non-numeric ones are ignored.
    assert (
        engine.evaluate(host_id="h", event_type="test.event", payload={"bytes": -100}, ts=T0) == []
    )
    assert (
        engine.evaluate(host_id="h", event_type="test.event", payload={"bytes": "n/a"}, ts=T0) == []
    )
    hits = engine.evaluate(
        host_id="h",
        event_type="test.event",
        payload={"bytes": 0.5 * mb},
        ts=T0 + timedelta(seconds=1),
    )
    assert len(hits) == 1
    assert hits[0].detail["total_bytes"] == int(1.1 * mb)
    assert hits[0].detail["threshold_mb"] == 1.0
    assert hits[0].detail["samples"] == 3


def test_sum_threshold_plain_threshold():
    rule = make_threshold(
        id="sum-plain",
        aggregate="sum",
        field="n",
        group_by=None,
        operator="gt",
        threshold=10,
        window_sec=10,
    )
    engine = RuleEngine([rule])
    assert engine.evaluate(host_id="h", event_type="test.event", payload={"n": 6}, ts=T0) == []
    hits = engine.evaluate(
        host_id="h", event_type="test.event", payload={"n": 5}, ts=T0 + timedelta(seconds=1)
    )
    assert hits[0].detail["total_bytes"] == 11
    assert hits[0].detail["threshold"] == 10.0


def test_late_events_keep_window_sorted():
    rule = make_threshold(
        id="late", aggregate="count", field=None, operator="gte", threshold=2, group_by=None
    )
    engine = RuleEngine([rule])
    assert engine.evaluate(host_id="h", event_type="test.event", payload={}, ts=T0) == []
    assert (
        engine.evaluate(
            host_id="h", event_type="test.event", payload={}, ts=T0 - timedelta(seconds=1)
        )
        == []
    )
    hits = engine.evaluate(
        host_id="h", event_type="test.event", payload={}, ts=T0 + timedelta(milliseconds=1)
    )
    assert hits[0].detail["count"] == 3


def test_condition_on_threshold_rule_filters_events():
    rule = make_threshold(
        id="filtered",
        conditions=[{"field": "proto", "operator": "equals", "value": "tcp"}],
        threshold=1,
        operator="gte",
    )
    engine = RuleEngine([rule])
    assert (
        engine.evaluate(
            host_id="h", event_type="test.event", payload={"port": 1, "proto": "udp"}, ts=T0
        )
        == []
    )
    assert (
        len(
            engine.evaluate(
                host_id="h", event_type="test.event", payload={"port": 2, "proto": "tcp"}, ts=T0
            )
        )
        == 1
    )


# ------------------------------------------------------------ alert integration
def test_alert_engine_uses_default_rules_for_phase2_events():
    engine = AlertEngine(cooldown_sec=0)
    fim = engine.evaluate(
        host_id="PC-1",
        event_type="fim.event",
        payload={"path": "/etc/passwd", "sensitive": True, "hash": "abc", "action": "modified"},
        ts=T0,
    )
    assert fim is not None
    assert (fim.category, fim.severity) == ("SENSITIVE_FILE_CHANGE", "critical")
    assert fim.detail["rule_id"] == "sensitive-file-change"
    assert fim.detail["rule_name"] == "تغییر فایل حساس"

    normal = engine.evaluate(
        host_id="PC-1",
        event_type="fim.event",
        payload={"path": "/home/u/notes.txt", "sensitive": False},
        ts=T0,
    )
    assert normal is not None
    assert (normal.category, normal.severity) == ("FIM_VIOLATION", "high")

    honey = engine.evaluate(
        host_id="PC-1",
        event_type="honeypot.touch",
        payload={"port": 23, "source_ip": "10.0.0.9", "username": "root"},
        ts=T0,
    )
    assert honey is not None
    assert (honey.category, honey.severity) == ("HONEYPOT_TOUCHED", "critical")
    assert honey.user == "root"

    proc = engine.evaluate(
        host_id="PC-1",
        event_type="process.suspicious",
        payload={"name": "mimikatz.exe", "pid": 42},
        ts=T0,
    )
    assert proc is not None
    assert (proc.category, proc.severity) == ("SUSPICIOUS_PROC", "medium")
    assert proc.detail["pid"] == 42

    policy = engine.evaluate(
        host_id="PC-1", event_type="policy.violation", payload={"policy": "panel"}, ts=T0
    )
    assert policy is not None
    assert (policy.category, policy.severity) == ("PANEL_ACCESS_ATTEMPT", "critical")


def test_alert_engine_port_scan_through_rule_engine():
    engine = AlertEngine(cooldown_sec=0)
    for index, port in enumerate(range(20, 31)):
        draft = engine.evaluate(
            host_id="PC-1",
            event_type="network.connection",
            payload={"port": port, "source_ip": "10.0.0.66"},
            ts=T0 + timedelta(milliseconds=50 * index),
        )
        if index < 10:
            assert draft is None
        else:
            assert draft is not None
            assert (draft.category, draft.severity) == ("PORT_SCAN", "high")
            assert draft.detail["rule_id"] == "port-scan"
            assert draft.detail["distinct_count"] == 11
            assert draft.detail["group"] == "10.0.0.66"


def test_alert_engine_replace_rules_and_per_rule_cooldown():
    engine = AlertEngine(cooldown_sec=60)
    custom = make_rule(id="custom", cooldown_sec=5)
    engine.replace_rules([custom])
    first = engine.evaluate(host_id="h", event_type="test.event", payload={"path": "/etc/x"}, ts=T0)
    assert first is not None and first.category == "TEST_CATEGORY"
    assert (
        engine.evaluate(host_id="h", event_type="test.event", payload={"path": "/etc/x"}, ts=T0)
        is None
    )
    assert engine.evaluate(
        host_id="h",
        event_type="test.event",
        payload={"path": "/etc/x"},
        ts=T0 + timedelta(seconds=6),
    )
    engine.reset()
    engine.replace_rules(
        [make_rule(id="aa", priority=1), make_rule(id="bb", priority=5, category="OTHER")]
    )
    # The highest priority rule fired first; once it cools down the next rule fires.
    assert engine.evaluate(host_id="h", event_type="test.event", payload={"path": "/etc/x"}, ts=T0)
    second = engine.evaluate(
        host_id="h", event_type="test.event", payload={"path": "/etc/x"}, ts=T0
    )
    assert second is not None and second.category == "TEST_CATEGORY"


def test_build_rule_engine_from_settings():
    class FakeSettings:
        traffic_spike_mb_min = 2.0
        traffic_window_sec = 15

    engine = build_rule_engine_from_settings(FakeSettings())
    rule = next(r for r in engine.rules if r.id == "traffic-spike")
    assert rule.threshold_mb == 2.0
    assert rule.window_sec == 15
