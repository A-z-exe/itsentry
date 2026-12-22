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


def test_phase2_detection_defaults() -> None:
    config = AgentConfig(api_key="k")
    assert config.fim_enabled is True
    assert config.honeypot_enabled is True
    assert config.honeypot_ports == [22, 23, 445, 3389]
    assert config.honeypot_host == "0.0.0.0"
    assert config.port_scan_enabled is True
    assert config.port_scan_threshold_ports == 10
    assert config.port_scan_window_sec == 5.0
    assert config.port_scan_interval_sec == 2.0
    assert config.fim_debounce_sec == 0.5
    assert any("/etc" in path for path in config.fim_paths)
    assert any("etc" in pattern for pattern in config.fim_sensitive_patterns)
    assert config.fim_baseline_file is None


def test_phase2_env_overrides() -> None:
    config = load_config(
        env={
            "SENTINEL_FIM_ENABLED": "false",
            "SENTINEL_HONEYPOT_ENABLED": "yes",
            "SENTINEL_HONEYPOT_PORTS": "2222, 2223,2222",
            "SENTINEL_PORT_SCAN_ENABLED": "0",
        }
    )
    assert config.fim_enabled is False
    assert config.honeypot_enabled is True
    assert config.honeypot_ports == [2222, 2223]
    assert config.port_scan_enabled is False


def test_phase2_honeypot_ports_coercion_and_validation() -> None:
    from_tuple = AgentConfig(api_key="k", honeypot_ports=(22, "23", 22))
    assert from_tuple.honeypot_ports == [22, 23]
    from_set = AgentConfig(api_key="k", honeypot_ports={3389})
    assert from_set.honeypot_ports == [3389]
    from_csv = AgentConfig(api_key="k", honeypot_ports=" 22 ,, 445 ")
    assert from_csv.honeypot_ports == [22, 445]
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", honeypot_ports=22)  # type: ignore[arg-type]
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", honeypot_ports=["abc"])
    for bad_port in (0, 65536):
        with pytest.raises(ValidationError):
            AgentConfig(api_key="k", honeypot_ports=[bad_port])


def test_phase2_path_list_coercion() -> None:
    from_csv = AgentConfig(api_key="k", fim_paths=" /etc , , /var/www ")
    assert from_csv.fim_paths == ["/etc", "/var/www"]
    from_tuple = AgentConfig(api_key="k", fim_sensitive_patterns=("/etc", " ", " C:\\Secret "))
    assert from_tuple.fim_sensitive_patterns == ["/etc", "C:\\Secret"]
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", fim_paths=123)  # type: ignore[arg-type]
    assert AgentConfig(api_key="k", fim_paths=[]).fim_paths == []


@pytest.mark.parametrize(
    "field", ["fim_interval_sec", "port_scan_window_sec", "port_scan_interval_sec"]
)
def test_phase2_intervals_must_be_positive(field: str) -> None:
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", **{field: 0})


def test_phase2_debounce_and_threshold_validation() -> None:
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", fim_debounce_sec=-0.1)
    assert AgentConfig(api_key="k", fim_debounce_sec=0).fim_debounce_sec == 0.0
    for bad in (0, 65536):
        with pytest.raises(ValidationError):
            AgentConfig(api_key="k", port_scan_threshold_ports=bad)


def test_example_config_file_is_valid() -> None:
    example = Path(__file__).resolve().parents[1] / "config.example.yaml"
    config = load_config(example, env={})
    assert config.api_key
    assert config.honeypot_ports == [22, 23, 445, 3389]
    assert config.port_scan_threshold_ports == 10
    assert config.fim_enabled is True


def test_phase4_env_overrides_and_defaults() -> None:
    defaults = AgentConfig(api_key="k")
    assert defaults.remote_actions_enabled is False
    assert defaults.allow_network_isolation is False
    assert defaults.dry_run_actions is False
    assert defaults.command_poll_interval_sec == 5.0
    assert defaults.isolation_max_sec == 1800.0
    assert defaults.quarantine_dir is None

    config = load_config(
        env={
            "SENTINEL_REMOTE_ACTIONS_ENABLED": "true",
            "SENTINEL_COMMAND_POLL_INTERVAL_SEC": "2.5",
            "SENTINEL_QUARANTINE_DIR": "  C:/quarantine  ",
            "SENTINEL_ALLOW_NETWORK_ISOLATION": "yes",
            "SENTINEL_DRY_RUN_ACTIONS": "on",
            "SENTINEL_ISOLATION_MAX_SEC": "60",
        }
    )
    assert config.remote_actions_enabled is True
    assert config.command_poll_interval_sec == 2.5
    assert config.quarantine_dir == "C:/quarantine"
    assert config.allow_network_isolation is True
    assert config.dry_run_actions is True
    assert config.isolation_max_sec == 60.0
    blank = load_config(
        env={"SENTINEL_QUARANTINE_DIR": "   ", "SENTINEL_REMOTE_ACTIONS_ENABLED": "0"}
    )
    assert blank.quarantine_dir is None
    assert blank.remote_actions_enabled is False


@pytest.mark.parametrize(
    "field", ["command_poll_interval_sec", "isolation_max_sec", "fim_interval_sec"]
)
def test_phase4_intervals_must_be_positive(field: str) -> None:
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", **{field: 0})


def test_phase5_defaults_are_opt_in() -> None:
    config = AgentConfig(api_key="k")
    assert config.usb_control_enabled is False
    assert config.usb_poll_interval_sec == 3.0
    assert config.dlp_enabled is False
    assert config.dlp_interval_sec == 10.0
    assert config.dlp_paths == []
    assert config.dlp_max_file_bytes == 1_048_576
    assert config.dns_monitor_enabled is False
    assert config.dns_interval_sec == 5.0
    assert config.dns_log_path is None
    assert config.dns_blocklist == []
    assert config.dns_suspicious_tlds == ["xyz", "top", "tk", "pw"]
    assert config.dns_max_domain_length == 50
    assert config.dns_query_threshold == 20
    assert config.dns_window_sec == 10.0
    assert config.dns_entropy_threshold == 3.6
    assert config.dns_anomaly_cooldown_sec == 300.0


def test_phase5_env_overrides_and_list_coercion() -> None:
    config = load_config(
        env={
            "SENTINEL_USB_CONTROL_ENABLED": "yes",
            "SENTINEL_USB_POLL_INTERVAL_SEC": "1.5",
            "SENTINEL_DLP_ENABLED": "on",
            "SENTINEL_DLP_INTERVAL_SEC": "4",
            "SENTINEL_DLP_PATHS": " C:/docs , , D:/share ",
            "SENTINEL_DLP_MAX_FILE_BYTES": "2048",
            "SENTINEL_DNS_MONITOR_ENABLED": "1",
            "SENTINEL_DNS_INTERVAL_SEC": "2.5",
            "SENTINEL_DNS_LOG_PATH": "  /var/log/dns.log  ",
            "SENTINEL_DNS_BLOCKLIST": "Bad.Example, bad.example, evil.test",
            "SENTINEL_DNS_SUSPICIOUS_TLDS": "XYZ, top",
            "SENTINEL_DNS_MAX_DOMAIN_LENGTH": "60",
            "SENTINEL_DNS_QUERY_THRESHOLD": "5",
            "SENTINEL_DNS_WINDOW_SEC": "3",
            "SENTINEL_DNS_ENTROPY_THRESHOLD": "4.2",
            "SENTINEL_DNS_ANOMALY_COOLDOWN_SEC": "30",
        }
    )
    assert config.usb_control_enabled is True
    assert config.usb_poll_interval_sec == 1.5
    assert config.dlp_enabled is True
    assert config.dlp_interval_sec == 4.0
    assert config.dlp_paths == ["C:/docs", "D:/share"]
    assert config.dlp_max_file_bytes == 2048
    assert config.dns_monitor_enabled is True
    assert config.dns_interval_sec == 2.5
    assert config.dns_log_path == "/var/log/dns.log"
    assert config.dns_blocklist == ["bad.example", "evil.test"]
    assert config.dns_suspicious_tlds == ["xyz", "top"]
    assert config.dns_max_domain_length == 60
    assert config.dns_query_threshold == 5
    assert config.dns_window_sec == 3.0
    assert config.dns_entropy_threshold == 4.2
    assert config.dns_anomaly_cooldown_sec == 30.0

    blank = load_config(env={"SENTINEL_DNS_LOG_PATH": "   "})
    assert blank.dns_log_path is None
    from_tuple = AgentConfig(api_key="k", dlp_paths=("a", " b ", ""))
    assert from_tuple.dlp_paths == ["a", "b"]
    from_set = AgentConfig(api_key="k", dns_blocklist={"A.test", "a.test"})
    assert from_set.dns_blocklist == ["a.test"]
    from_list = AgentConfig(api_key="k", dns_suspicious_tlds=["TOP", " ", "xyz"])
    assert from_list.dns_suspicious_tlds == ["top", "xyz"]


@pytest.mark.parametrize("field", ["usb_poll_interval_sec", "dlp_interval_sec", "dns_interval_sec"])
def test_phase5_intervals_must_be_positive(field: str) -> None:
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", **{field: 0})


def test_phase5_numeric_bounds() -> None:
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", dns_entropy_threshold=9)
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", dns_max_domain_length=5)
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", dns_query_threshold=1)
    with pytest.raises(ValidationError):
        AgentConfig(api_key="k", dlp_max_file_bytes=0)
