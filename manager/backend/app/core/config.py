"""Application configuration (environment-driven; no secrets in code)."""

from functools import lru_cache

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    """Runtime settings loaded from environment variables / `.env`.

    Every field maps to a ``SENTINEL_<FIELD>`` environment variable.
    """

    model_config = SettingsConfigDict(
        env_prefix="SENTINEL_",
        env_file=".env",
        env_file_encoding="utf-8",
        extra="ignore",
        case_sensitive=False,
    )

    env: str = "development"
    log_level: str = "INFO"

    # Database
    database_url: str = "sqlite:///./sentinel.db"
    redis_url: str = "redis://localhost:6379/0"

    # Auth
    jwt_secret: str = "dev-only-change-me-0123456789abcdef0123456789abcdef"
    jwt_algorithm: str = "HS256"
    access_token_expire_minutes: int = 60
    admin_username: str = "admin"
    admin_password: str = "change-me-admin-password"
    agent_api_key: str = "dev-agent-key-change-me"

    # Telegram
    telegram_bot_token: str = ""
    telegram_chat_id: str = ""
    telegram_dry_run: bool = True

    # Agent ingest / detection
    heartbeat_timeout_sec: int = 120
    sweeper_interval_sec: int = 30
    traffic_spike_mb_min: float = 100.0
    traffic_window_sec: int = 60
    alert_cooldown_sec: int = 60
    suspicious_processes: str = (
        "powershell.exe,powershell,mshta.exe,certutil.exe,wscript.exe,cscript.exe,nc.exe,ncat,"
        "mimikatz.exe"
    )

    # AI assistant (Phase 3). Provider is one of: disabled, openai, ollama.
    ai_provider: str = "disabled"
    openai_api_key: str = ""
    openai_base_url: str = "https://api.openai.com/v1"
    openai_model: str = "gpt-4o-mini"
    ollama_base_url: str = "http://localhost:11434"
    ollama_model: str = "llama3.1"
    ai_timeout_sec: float = 30.0
    ai_max_tokens: int = 600
    ai_temperature: float = 0.2

    # Traffic anomaly detection (Phase 3). Method: zscore, isolation_forest, hybrid.
    anomaly_enabled: bool = True
    anomaly_method: str = "hybrid"
    anomaly_interval_sec: int = 60
    anomaly_min_samples: int = 12
    anomaly_zscore_threshold: float = 3.5
    anomaly_lookback_hours: int = 24
    anomaly_max_samples: int = 500
    anomaly_baseline_max: int = 200

    # Daily report scheduler (Phase 3).
    daily_report_enabled: bool = False
    daily_report_hour_utc: int = 7
    daily_report_check_sec: int = 300

    # Response actions, playbooks and audit (Phase 4).
    response_enabled: bool = True
    action_confirmation_ttl_sec: int = 300
    action_delivery_ttl_sec: int = 3600
    action_confirm_required_kinds: str = (
        "kill_process,network_isolate,quarantine_file,screen_capture"
    )
    playbook_enabled: bool = True
    max_action_result_bytes: int = 2_000_000
    action_result_event_max_chars: int = 4000

    # Advanced platform features (Phase 5).
    threat_intel_enabled: bool = False
    abuseipdb_api_key: str = ""
    virustotal_api_key: str = ""
    threat_intel_base_url_abuseipdb: str = "https://api.abuseipdb.com/api/v2"
    threat_intel_base_url_virustotal: str = "https://www.virustotal.com/api/v3"
    threat_intel_timeout_sec: float = 10.0
    threat_intel_cache_ttl_sec: int = 3600
    yara_enabled: bool = True
    yara_max_scan_bytes: int = 1_000_000
    yara_max_rules: int = 200
    compliance_enabled: bool = True
    compliance_org_name: str = "Sentinel Security"
    multi_tenant_enabled: bool = True
    default_tenant_id: str = "default"
    default_tenant_name: str = "Default Tenant"

    # Misc
    cors_origins: str = "http://localhost:3000,http://localhost:5173"

    @property
    def ai_provider_name(self) -> str:
        """Normalised AI provider name (``disabled``/``openai``/``ollama``)."""
        return self.ai_provider.strip().lower()

    @property
    def ai_enabled(self) -> bool:
        return self.ai_provider_name in {"openai", "ollama"}

    @property
    def anomaly_method_name(self) -> str:
        """Normalised anomaly detection method."""
        return self.anomaly_method.strip().lower()

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def suspicious_process_list(self) -> list[str]:
        return [p.strip().lower() for p in self.suspicious_processes.split(",") if p.strip()]

    @property
    def action_confirm_required_set(self) -> set[str]:
        """Action kinds that require two-step confirmation."""
        return {
            item.strip().lower()
            for item in self.action_confirm_required_kinds.split(",")
            if item.strip()
        }

    @property
    def is_production(self) -> bool:
        return self.env.lower() == "production"

    @property
    def configured_threat_intel_sources(self) -> list[str]:
        """Return the external threat-intel providers that have API keys configured."""
        sources: list[str] = []
        if self.threat_intel_enabled:
            if self.abuseipdb_api_key:
                sources.append("abuseipdb")
            if self.virustotal_api_key:
                sources.append("virustotal")
        return sources

    @property
    def threat_intel_available(self) -> bool:
        return bool(self.configured_threat_intel_sources)


@lru_cache
def get_settings() -> Settings:
    """Return the cached settings instance."""
    return Settings()
