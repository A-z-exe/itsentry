"""Agent configuration loaded from YAML/JSON files and environment overrides.

Environment overrides (highest priority):
``SENTINEL_MANAGER_URL``, ``SENTINEL_AGENT_API_KEY``, ``SENTINEL_HOST_ID``,
``SENTINEL_VERIFY_TLS``, ``SENTINEL_LOG_LEVEL`` and ``SENTINEL_HEARTBEAT_INTERVAL_SEC``.
"""

from __future__ import annotations

import json
import os
import re
import socket
from collections.abc import Mapping
from pathlib import Path
from typing import Any

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator

HOST_ID_PATTERN = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.\-]{0,63}$")

DEFAULT_SUSPICIOUS_PROCESSES: list[str] = [
    "powershell.exe",
    "powershell",
    "mshta.exe",
    "certutil.exe",
    "wscript.exe",
    "cscript.exe",
    "nc.exe",
    "ncat",
    "mimikatz.exe",
]

ENV_OVERRIDES: dict[str, str] = {
    "SENTINEL_MANAGER_URL": "manager_url",
    "SENTINEL_AGENT_API_KEY": "api_key",
    "SENTINEL_HOST_ID": "host_id",
    "SENTINEL_VERIFY_TLS": "verify_tls",
    "SENTINEL_LOG_LEVEL": "log_level",
    "SENTINEL_HEARTBEAT_INTERVAL_SEC": "heartbeat_interval_sec",
}


def sanitize_host_id(value: str) -> str:
    """Coerce an arbitrary hostname into a valid Sentinel host id."""
    cleaned = re.sub(r"[^A-Za-z0-9_.\-]", "-", value.strip()).strip("-. ")
    if not cleaned:
        return "HOST"
    if not cleaned[0].isalnum():
        cleaned = f"HOST-{cleaned}"
    return cleaned[:64]


def default_host_id() -> str:
    """Return a host-id derived from this machine's hostname."""
    return sanitize_host_id(socket.gethostname() or "host-unknown")


class AgentConfig(BaseModel):
    """Runtime configuration for a Sentinel agent instance."""

    model_config = ConfigDict(extra="ignore")

    manager_url: str = "http://localhost:8000"
    api_key: str = ""
    host_id: str = Field(default_factory=default_host_id)

    heartbeat_interval_sec: float = 30.0
    network_interval_sec: float = 15.0
    process_interval_sec: float = 20.0

    batch_size: int = 20
    flush_interval_sec: float = 3.0
    request_timeout_sec: float = 10.0
    token_refresh_margin_sec: int = 300

    suspicious_processes: list[str] = Field(
        default_factory=lambda: list(DEFAULT_SUSPICIOUS_PROCESSES)
    )

    # Transport security: HTTPS verification and optional mTLS client certs.
    verify_tls: bool = True
    ca_cert: str | None = None
    client_cert: str | None = None
    client_key: str | None = None

    log_level: str = "INFO"

    @field_validator("manager_url")
    @classmethod
    def _validate_manager_url(cls, value: str) -> str:
        url = value.strip().rstrip("/")
        if not url.startswith(("http://", "https://")):
            raise ValueError("manager_url must start with http:// or https://")
        return url

    @field_validator("host_id")
    @classmethod
    def _validate_host_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not HOST_ID_PATTERN.match(cleaned):
            raise ValueError("host_id must match ^[A-Za-z0-9][A-Za-z0-9_.-]{0,63}$ (no spaces)")
        return cleaned

    @field_validator("log_level")
    @classmethod
    def _validate_log_level(cls, value: str) -> str:
        level = value.strip().upper()
        if level not in {"DEBUG", "INFO", "WARNING", "ERROR", "CRITICAL"}:
            raise ValueError(f"Unsupported log level: {value}")
        return level

    @field_validator(
        "heartbeat_interval_sec",
        "network_interval_sec",
        "process_interval_sec",
        "flush_interval_sec",
        "request_timeout_sec",
    )
    @classmethod
    def _validate_positive_interval(cls, value: float) -> float:
        if value <= 0:
            raise ValueError("interval values must be greater than zero")
        return value

    @field_validator("batch_size")
    @classmethod
    def _validate_batch_size(cls, value: int) -> int:
        if not 1 <= value <= 100:
            raise ValueError("batch_size must be between 1 and 100")
        return value

    @field_validator("suspicious_processes", mode="before")
    @classmethod
    def _coerce_process_list(cls, value: Any) -> Any:
        if isinstance(value, str):
            return [item.strip().lower() for item in value.split(",") if item.strip()]
        if isinstance(value, list):
            return [str(item).strip().lower() for item in value if str(item).strip()]
        return value


def _coerce_env_value(field_name: str, raw: str) -> Any:
    if field_name in {"verify_tls"}:
        return raw.strip().lower() in {"1", "true", "yes", "on"}
    if field_name in {"heartbeat_interval_sec"}:
        return float(raw)
    return raw.strip()


def _parse_config_file(path: Path) -> dict[str, Any]:
    """Read a YAML or JSON configuration file into a dict."""
    text = path.read_text(encoding="utf-8")
    if path.suffix.lower() == ".json":
        data = json.loads(text)
    else:
        data = yaml.safe_load(text)
    if data is None:
        return {}
    if not isinstance(data, dict):
        raise ValueError(f"Config file {path} must contain a mapping at top level")
    return data


def load_config(
    path: str | Path | None = None, env: Mapping[str, str] | None = None
) -> AgentConfig:
    """Load configuration from optional file, then apply environment overrides."""
    data: dict[str, Any] = {}
    if path is not None:
        config_path = Path(path)
        if not config_path.exists():
            raise FileNotFoundError(f"Config file not found: {config_path}")
        data.update(_parse_config_file(config_path))

    environ = os.environ if env is None else env
    for env_name, field_name in ENV_OVERRIDES.items():
        raw = environ.get(env_name)
        if raw is not None and raw != "":
            data[field_name] = _coerce_env_value(field_name, raw)
    return AgentConfig(**data)
