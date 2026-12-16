"""Authentication endpoints: user login/me and agent token exchange."""

import hmac
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, status
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.api.deps import get_current_user
from app.core.config import Settings, get_settings
from app.core.security import create_access_token, verify_password
from app.db.session import get_db
from app.models.user import User
from app.schemas import AgentTokenRequest, AgentTokenResponse, LoginRequest, TokenResponse, UserOut

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])
agent_auth_router = APIRouter(prefix="/api/v1/agents", tags=["agents"])


@router.post("/login", response_model=TokenResponse)
def login(
    body: LoginRequest,
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> TokenResponse:
    """Exchange username/password for a user JWT."""
    user = db.scalar(select(User).where(User.username == body.username))
    if user is None or not verify_password(body.password, user.hashed_password):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="نام کاربری یا رمز عبور نادرست است",
        )
    if not user.is_active:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="حساب کاربری غیرفعال است",
        )
    token = create_access_token(
        user.username,
        scope="user",
        uid=user.id,
        role=user.role,
        settings=settings,
    )
    return TokenResponse(
        access_token=token,
        expires_in=settings.access_token_expire_minutes * 60,
        user=UserOut.model_validate(user),
    )


@router.get("/me", response_model=UserOut)
def me(user: Annotated[User, Depends(get_current_user)]) -> UserOut:
    """Return the currently authenticated user."""
    return UserOut.model_validate(user)


@agent_auth_router.post("/token", response_model=AgentTokenResponse)
def agent_token(
    body: AgentTokenRequest,
    settings: Annotated[Settings, Depends(get_settings)],
) -> AgentTokenResponse:
    """Exchange the shared agent API key for a short-lived, host-bound JWT."""
    expected = settings.agent_api_key or ""
    if not expected or not hmac.compare_digest(body.api_key, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="کلید Agent نامعتبر است",
        )
    token = create_access_token(
        body.host_id,
        scope="agent",
        host_id=body.host_id,
        settings=settings,
    )
    return AgentTokenResponse(
        access_token=token,
        expires_in=settings.access_token_expire_minutes * 60,
    )
