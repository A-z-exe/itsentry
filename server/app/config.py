import os

from pydantic import BaseModel


class Settings(BaseModel):
    db_url: str = os.getenv("ITSENTRY_DB_URL", "postgresql+psycopg2://itsentry:itsentry_dev_pw@localhost/itsentry")
    mqtt_url: str = os.getenv("ITSENTRY_MQTT", "mqtt://localhost:1883")
    ollama_url: str = os.getenv("ITSENTRY_OLLAMA", "http://localhost:11434")
    ollama_model: str = os.getenv("ITSENTRY_OLLAMA_MODEL", "qwen2.5:7b")
    telegram_bot_token: str = os.getenv("ITSENTRY_TELEGRAM_BOT_TOKEN", "")
    telegram_chat_id: str = os.getenv("ITSENTRY_TELEGRAM_CHAT_ID", "")
    traffic_spike_mb_min: int = int(os.getenv("ITSENTRY_TRAFFIC_SPIKE_MB_MIN", "100"))
    heartbeat_timeout_sec: int = int(os.getenv("ITSENTRY_HEARTBEAT_TIMEOUT_SEC", "120"))


settings = Settings()
