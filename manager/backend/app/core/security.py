"""Password hashing (bcrypt) and JWT helpers."""

from datetime import datetime, timedelta, timezone
from typing import Any

import bcrypt
import jwt

from app.core.config import Settings, get_settings

VALID_SCOPES = ("user", "agent")


class TokenError(Exception):
    """Raised when a JWT is missing, malformed, expired or has the wrong scope."""


def hash_password(password: str) -> str:
    """Hash a plaintext password with bcrypt."""
    return bcrypt.hashpw(password.encode("utf-8"), bcrypt.gensalt()).decode("utf-8")


def verify_password(password: str, hashed_password: str) -> bool:
    """Verify a plaintext password against a bcrypt hash without raising."""
    try:
        return bcrypt.checkpw(password.encode("utf-8"), hashed_password.encode("utf-8"))
    except (ValueError, TypeError):
        return False


def create_access_token(
    subject: str,
    *,
    scope: str,
    uid: int | None = None,
    role: str | None = None,
    host_id: str | None = None,
    expires_minutes: int | None = None,
    settings: Settings | None = None,
) -> str:
    """Create a signed JWT with the given scope and claims."""
    if scope not in VALID_SCOPES:
        raise ValueError(f"Unsupported scope: {scope}")
    cfg = settings or get_settings()
    now = datetime.now(timezone.utc)
    minutes = cfg.access_token_expire_minutes if expires_minutes is None else expires_minutes
    payload: dict[str, Any] = {
        "sub": subject,
        "scope": scope,
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=minutes)).timestamp()),
    }
    if uid is not None:
        payload["uid"] = uid
    if role is not None:
        payload["role"] = role
    if host_id is not None:
        payload["host_id"] = host_id
    return jwt.encode(payload, cfg.jwt_secret, algorithm=cfg.jwt_algorithm)


def decode_token(token: str, settings: Settings | None = None) -> dict[str, Any]:
    """Decode and validate a JWT; raise TokenError on any problem."""
    cfg = settings or get_settings()
    try:
        payload = jwt.decode(token, cfg.jwt_secret, algorithms=[cfg.jwt_algorithm])
    except jwt.PyJWTError as exc:
        raise TokenError(str(exc)) from exc
    if not isinstance(payload, dict) or payload.get("scope") not in VALID_SCOPES:
        raise TokenError("Invalid token scope")
    return payload
