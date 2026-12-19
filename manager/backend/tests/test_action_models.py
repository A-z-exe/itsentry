"""Validation, template rendering and playbook YAML model tests."""

from __future__ import annotations

import pytest

from app.engines.action_models import (
    ACTION_KINDS,
    ActionParamError,
    render_templates,
    validate_action_params,
    validate_template_params,
)
from app.engines.playbook_models import (
    PlaybookDefinition,
    dump_playbooks_document,
    load_default_playbooks,
    parse_playbooks_document,
)


def test_kill_process_requires_integer_pid_above_minimum():
    assert validate_action_params("kill_process", {"pid": 4321}) == {"pid": 4321}
    assert validate_action_params("kill_process", {"pid": "4321", "name": " x.exe "}) == {
        "pid": 4321,
        "name": "x.exe",
    }
    assert validate_action_params("kill_process", {"pid": 100, "force": True})["force"] is True
    for bad in ({}, {"pid": 1}, {"pid": 4.5}, {"pid": True}, {"pid": "abc"}, {"pid": 99999999999}):
        with pytest.raises(ActionParamError):
            validate_action_params("kill_process", bad)


def test_network_commands_and_screen_capture_params():
    assert validate_action_params("network_isolate", None) == {}
    assert validate_action_params("network_isolate", {"allow_manager": 1, "reason": " test "}) == {
        "allow_manager": True,
        "reason": "test",
    }
    with pytest.raises(ActionParamError):
        validate_action_params("network_isolate", {"reason": "   "})
    assert validate_action_params("network_restore", {"ignored": 1}) == {}
    assert validate_action_params("screen_capture", {"monitor": 1, "format": "JPEG"}) == {
        "monitor": 1,
        "format": "jpeg",
    }
    assert validate_action_params("screen_capture", {"max_width": 1920}) == {"max_width": 1920}
    with pytest.raises(ActionParamError):
        validate_action_params("screen_capture", {"format": "gif"})
    with pytest.raises(ActionParamError):
        validate_action_params("screen_capture", {"monitor": 99})
    with pytest.raises(ActionParamError):
        validate_action_params("screen_capture", {"max_width": 5})


def test_quarantine_and_restore_file_params():
    assert validate_action_params(
        "quarantine_file", {"path": " C:/tmp/bad.exe ", "reason": "x"}
    ) == {
        "path": "C:/tmp/bad.exe",
        "reason": "x",
    }
    with pytest.raises(ActionParamError):
        validate_action_params("quarantine_file", {"path": "a\x00b"})
    with pytest.raises(ActionParamError):
        validate_action_params("quarantine_file", {})
    with pytest.raises(ActionParamError):
        validate_action_params("restore_file", {})
    assert validate_action_params("restore_file", {"quarantine_id": "q-1"}) == {
        "quarantine_id": "q-1"
    }


def test_unknown_kind_and_bad_shapes_are_rejected():
    with pytest.raises(ActionParamError):
        validate_action_params("format_disk", {})
    with pytest.raises(ActionParamError):
        validate_action_params("network_restore", ["not", "a", "dict"])  # type: ignore[arg-type]
    assert "kill_process" in ACTION_KINDS


def test_template_params_accept_placeholders_but_keep_required_keys():
    assert validate_template_params("kill_process", {"pid": "{{detail.pid}}"}) == {
        "pid": "{{detail.pid}}"
    }
    with pytest.raises(ActionParamError):
        validate_template_params("kill_process", {})
    with pytest.raises(ActionParamError):
        validate_template_params("quarantine_file", {})
    assert validate_template_params("network_isolate", {"reason": "x"}) == {"reason": "x"}
    with pytest.raises(ActionParamError):
        validate_template_params("unknown", {})


def test_render_templates_resolves_full_and_embedded_placeholders():
    context = {"detail": {"pid": 4321}, "host_id": "PC-1", "alert": {"severity": "high"}}
    assert render_templates("{{detail.pid}}", context) == 4321
    assert render_templates("pid={{ detail.pid }} on {{host_id}}", context) == "pid=4321 on PC-1"
    assert render_templates({"a": ["{{alert.severity}}", 3], "b": "plain"}, context) == {
        "a": ["high", 3],
        "b": "plain",
    }
    assert render_templates(5, context) == 5
    with pytest.raises(ActionParamError):
        render_templates("{{detail.nope}}", context)
    with pytest.raises(ActionParamError):
        render_templates("{{detail.pid}}", context, depth=20)


def test_trigger_matching_and_normalisation():
    definition = PlaybookDefinition.model_validate(
        {
            "id": "test-playbook",
            "name": "Test",
            "trigger": {"categories": "suspicious_proc, honeypot_touched", "severities": ["HIGH"]},
            "actions": [{"kind": "network_isolate", "params": {"allow_manager": True}}],
        }
    )
    assert definition.trigger.categories == ["SUSPICIOUS_PROC", "HONEYPOT_TOUCHED"]
    assert definition.trigger.severities == ["high"]
    assert definition.trigger.matches("SUSPICIOUS_PROC", "high")
    assert not definition.trigger.matches("SUSPICIOUS_PROC", "low")
    assert not definition.trigger.matches("PORT_SCAN", "high")
    empty = PlaybookDefinition.model_validate(
        {
            "id": "any-alert",
            "name": "Any",
            "trigger": {"categories": None, "severities": None},
            "actions": [{"kind": "network_restore"}],
        }
    )
    assert empty.trigger.matches("ANYTHING", "low")


def test_playbook_definition_validation_errors():
    base = {
        "id": "good-id",
        "name": "Name",
        "actions": [{"kind": "network_restore"}],
    }
    with pytest.raises(ValueError):
        PlaybookDefinition.model_validate({**base, "id": "Bad ID"})
    with pytest.raises(ValueError):
        PlaybookDefinition.model_validate({**base, "actions": []})
    with pytest.raises(ValueError):
        PlaybookDefinition.model_validate({**base, "actions": [{"kind": "network_restore"}] * 11})
    with pytest.raises(ValueError):
        PlaybookDefinition.model_validate({**base, "trigger": {"categories": ["bad category"]}})
    with pytest.raises(ValueError):
        PlaybookDefinition.model_validate({**base, "trigger": {"severities": ["urgent"]}})
    with pytest.raises(ValueError):
        PlaybookDefinition.model_validate({**base, "extra": True})
    with pytest.raises(ValueError):
        PlaybookDefinition.model_validate(
            {**base, "actions": [{"kind": "kill_process", "params": {}}]}
        )


def test_parse_and_dump_roundtrip_yaml_and_json():
    definition = PlaybookDefinition.model_validate(
        {
            "id": "roundtrip-1",
            "name": "Roundtrip",
            "priority": 5,
            "actions": [{"kind": "kill_process", "params": {"pid": "{{detail.pid}}"}}],
        }
    )
    for fmt in ("yaml", "json"):
        dumped = dump_playbooks_document([definition], fmt=fmt)
        parsed = parse_playbooks_document(dumped, fmt)
        assert parsed[0].id == "roundtrip-1"
        assert parsed[0].actions[0].params == {"pid": "{{detail.pid}}"}
    assert parse_playbooks_document(dump_playbooks_document([definition], "json"))[0].id == (
        "roundtrip-1"
    )
    single = '{"id": "single-pb", "name": "S", "actions": [{"kind": "network_restore"}]}'
    assert parse_playbooks_document(single, "auto")[0].id == "single-pb"
    assert parsed[0].model_dump(mode="json")["name"] == "Roundtrip"


def test_parse_document_rejects_bad_input():
    with pytest.raises(ValueError):
        parse_playbooks_document("", "yaml")
    with pytest.raises(ValueError):
        parse_playbooks_document("{bad json", "json")
    with pytest.raises(ValueError):
        parse_playbooks_document("a: [unclosed", "yaml")
    with pytest.raises(ValueError):
        parse_playbooks_document("- just-a-string", "yaml")
    with pytest.raises(ValueError):
        parse_playbooks_document("playbooks: []", "yaml")
    with pytest.raises(ValueError):
        parse_playbooks_document("just a string", "yaml")
    with pytest.raises(ValueError):
        parse_playbooks_document("x", "xml")
    duplicate = (
        '{"playbooks": ['
        '{"id": "dup-pb", "name": "A", "actions": [{"kind": "network_restore"}]},'
        '{"id": "dup-pb", "name": "B", "actions": [{"kind": "network_restore"}]}]}'
    )
    with pytest.raises(ValueError):
        parse_playbooks_document(duplicate, "json")


def test_builtin_default_playbooks_load_disabled_and_safe():
    playbooks = load_default_playbooks()
    ids = {item.id for item in playbooks}
    assert {"auto-isolate-critical", "quarantine-suspicious-process"} <= ids
    assert all(not item.enabled for item in playbooks)
    quarantine = next(item for item in playbooks if item.id == "quarantine-suspicious-process")
    kinds = [spec.kind for spec in quarantine.actions]
    assert kinds == ["kill_process", "network_isolate"]
    assert quarantine.actions[0].params["pid"] == "{{detail.pid}}"
