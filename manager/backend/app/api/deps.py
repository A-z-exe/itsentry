"""Shared FastAPI dependencies: user JWT, agent credentials, engine and notifier."""

import hmac
from dataclasses import dataclass
from typing import Annotated

from fastapi import Depends, Header, HTTPException, Request, status
from sqlalchemy.orm import Session

from app.core.config import Settings, get_settings
from app.core.security import TokenError, decode_token
from app.db.session import get_db
from app.engines.alert_engine import AlertEngine
from app.models.user import User
from app.services.llm import LLMClient
from app.services.telegram import TelegramNotifier
from app.services.ws_hub import ActionHub

_UNAUTHORIZED_HEADERS = {"WWW-Authenticate": "Bearer"}


def _bearer_token(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def _unauthorized(detail: str) -> HTTPException:
    return HTTPException(
        status_code=status.HTTP_401_UNAUTHORIZED,
        detail=detail,
        headers=_UNAUTHORIZED_HEADERS,
    )


def get_current_user(
    authorization: Annotated[str | None, Header()] = None,
    db: Annotated[Session, Depends(get_db)] = None,  # type: ignore[assignment]
) -> User:
    """Resolve the authenticated Dashboard user from a ``scope=user`` JWT."""
    token = _bearer_token(authorization)
    if token is None:
        raise _unauthorized("احراز هویت لازم است")
    try:
        payload = decode_token(token)
    except TokenError as exc:
        raise _unauthorized("توکن نامعتبر یا منقضی است") from exc
    if payload.get("scope") != "user":
        raise _unauthorized("این توکن برای دسترسی کاربران معتبر نیست")
    uid = payload.get("uid")
    user = db.get(User, uid) if isinstance(uid, int) else None
    if user is None or user.username != payload.get("sub") or not user.is_active:
        raise _unauthorized("کاربر معتبر نیست یا غیرفعال شده است")
    return user


@dataclass(frozen=True)
class AgentPrincipal:
    """Authenticated agent identity.

    ``host_id`` is ``None`` when authenticated with the shared API key and set
    to the bound host when authenticated with an agent-scoped JWT.
    """

    mode: str
    host_id: str | None = None


def get_agent_principal(
    x_agent_key: Annotated[str | None, Header(alias="X-Agent-Key")] = None,
    authorization: Annotated[str | None, Header()] = None,
    settings: Annotated[Settings, Depends(get_settings)] = None,  # type: ignore[assignment]
) -> AgentPrincipal:
    """Authenticate an agent via ``X-Agent-Key`` or a ``scope=agent`` JWT."""
    if x_agent_key is not None:
        expected = settings.agent_api_key
        if expected and hmac.compare_digest(x_agent_key, expected):
            return AgentPrincipal(mode="api_key")
        raise _unauthorized("کلید Agent نامعتبر است")

    token = _bearer_token(authorization)
    if token is None:
        raise _unauthorized("احراز هویت Agent لازم است")
    try:
        payload = decode_token(token)
    except TokenError as exc:
        raise _unauthorized("توکن Agent نامعتبر یا منقضی است") from exc
    if payload.get("scope") != "agent" or not payload.get("host_id"):
        raise _unauthorized("توکن Agent نامعتبر است")
    return AgentPrincipal(mode="token", host_id=str(payload["host_id"]))


def ensure_host_allowed(principal: AgentPrincipal, host_id: str) -> None:
    """Reject host-bound agent tokens used for a different host."""
    if principal.host_id is not None and principal.host_id != host_id:
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="این توکن برای سیستم دیگری صادر شده است",
        )


def get_alert_engine(request: Request) -> AlertEngine:
    """Return the app-scoped alert engine instance."""
    return request.app.state.alert_engine


def get_notifier(request: Request) -> TelegramNotifier:
    """Return the app-scoped Telegram notifier instance."""
    return request.app.state.notifier


def get_llm(request: Request) -> LLMClient:
    """Return the app-scoped LLM client instance."""
    return request.app.state.llm


def get_action_hub(request: Request) -> ActionHub:
    """Return the app-scoped WebSocket action hub."""
    return request.app.state.action_hub


def require_admin(user: Annotated[User, Depends(get_current_user)]) -> User:
    """Restrict an endpoint to administrators (least privilege)."""
    if user.role != "admin":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="این عملیات فقط برای مدیران مجاز است",
        )
    return user
