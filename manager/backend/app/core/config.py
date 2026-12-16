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

    # Misc
    cors_origins: str = "http://localhost:3000,http://localhost:5173"

    @property
    def cors_origin_list(self) -> list[str]:
        return [origin.strip() for origin in self.cors_origins.split(",") if origin.strip()]

    @property
    def suspicious_process_list(self) -> list[str]:
        return [p.strip().lower() for p in self.suspicious_processes.split(",") if p.strip()]

    @property
    def is_production(self) -> bool:
        return self.env.lower() == "production"


@lru_cache
def get_settings() -> Settings:
    """Return the cached settings instance."""
    return Settings()
