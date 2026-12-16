"""Tests for sentinel_agent.config."""

from __future__ import annotations

import json
from pathlib import Path

import pytest
from pydantic import ValidationError

from sentinel_agent.config import (
    DEFAULT_SUSPICIOUS_PROCESSES,
    AgentConfig,
    default_host_id,
    load_config,
    sanitize_host_id,
)


def test_defaults_are_sane() -> None:
    config = AgentConfig(api_key="k")
    assert config.manager_url == "http://localhost:8000"
    assert config.heartbeat_interval_sec == 30.0
    assert config.batch_size == 20
    assert config.suspicious_processes == DEFAULT_SUSPICIOUS_PROCESSES
    assert config.verify_tls is True
    assert config.host_id
    assert "\n" not in config.host_id


def test_sanitize_host_id() -> None:
    assert sanitize_host_id("PC-ENG-07") == "PC-ENG-07"
    assert sanitize_host_id("  my host!  ") == "my-host"
    assert sanitize_host_id("---") == "HOST"
    assert sanitize_host_id("") == "HOST"
    assert sanitize_host_id("_.abc") == "HOST-_.abc"
    assert sanitize_host_id("a" * 100) == "a" * 64


def test_default_host_id_is_valid() -> None:
    host_id = default_host_id()
    assert AgentConfig(api_key="k", host_id=host_id).host_id == host_id


def test_manager_url_is_normalised() -> None:
    assert AgentConfig(api_key="k", manager_url=" https://mgr.local/ ").manager_url == (
        "https://mgr.local"
    )


@pytest.mark.parametrize("bad_url", ["ftp://x", "mgr.local", ""])
def test_manager_url_rejects_invalid(bad_url: str) -> None:
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", manager_url=bad_url)


@pytest.mark.parametrize("bad_host", ["has space", "-leading", "", "a" * 65, "host/1"])
def test_host_id_rejects_invalid(bad_host: str) -> None:
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", host_id=bad_host)


def test_log_level_is_upper_cased_and_validated() -> None:
    assert AgentConfig(api_key="k", log_level="debug").log_level == "DEBUG"
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", log_level="LOUD")


@pytest.mark.parametrize(
    "field",
    [
        "heartbeat_interval_sec",
        "network_interval_sec",
        "process_interval_sec",
        "flush_interval_sec",
        "request_timeout_sec",
    ],
)
def test_intervals_must_be_positive(field: str) -> None:
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", **{field: 0})


@pytest.mark.parametrize("size", [0, 101])
def test_batch_size_bounds(size: int) -> None:
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", batch_size=size)


def test_suspicious_processes_coercion() -> None:
    from_csv = AgentConfig(api_key="k", suspicious_processes=" Evil.exe , ,nc.exe ")
    assert from_csv.suspicious_processes == ["evil.exe", "nc.exe"]
    from_list = AgentConfig(api_key="k", suspicious_processes=["A.exe", " ", "B.exe"])
    assert from_list.suspicious_processes == ["a.exe", "b.exe"]


def test_load_config_from_yaml_and_env(tmp_path: Path) -> None:
    cfg_file = tmp_path / "config.yaml"
    cfg_file.write_text(
        "manager_url: https://mgr.example\napi_key: from-file\nhost_id: PC-1\nbatch_size: 5\n",
        encoding="utf-8",
    )
    env = {
        "SENTINEL_MANAGER_URL": "https://override.example/",
        "SENTINEL_AGENT_API_KEY": "from-env",
        "SENTINEL_VERIFY_TLS": "false",
        "SENTINEL_LOG_LEVEL": "warning",
        "SENTINEL_HEARTBEAT_INTERVAL_SEC": "12.5",
        "UNRELATED": "x",
    }
    config = load_config(cfg_file, env=env)
    assert config.manager_url == "https://override.example"
    assert config.api_key == "from-env"
    assert config.host_id == "PC-1"
    assert config.batch_size == 5
    assert config.verify_tls is False
    assert config.log_level == "WARNING"
    assert config.heartbeat_interval_sec == 12.5


def test_load_config_json_and_empty_yaml(tmp_path: Path) -> None:
    json_file = tmp_path / "config.json"
    json_file.write_text(json.dumps({"api_key": "json-key", "host_id": "PC-2"}), encoding="utf-8")
    config = load_config(json_file, env={})
    assert config.api_key == "json-key"
    assert config.host_id == "PC-2"

    empty = tmp_path / "empty.yaml"
    empty.write_text("", encoding="utf-8")
    assert load_config(empty, env={}).api_key == ""


def test_load_config_rejects_non_mapping_and_missing(tmp_path: Path) -> None:
    bad = tmp_path / "bad.yaml"
    bad.write_text("- a\n- b\n", encoding="utf-8")
    with pytest.raises(ValueError):
        load_config(bad, env={})
    with pytest.raises(FileNotFoundError):
        load_config(tmp_path / "missing.yaml", env={})


def test_verify_tls_env_truthy() -> None:
    for raw in ("1", "true", "YES", "on"):
        assert load_config(env={"SENTINEL_VERIFY_TLS": raw}).verify_tls is True
    assert load_config(env={"SENTINEL_VERIFY_TLS": "0"}).verify_tls is False
