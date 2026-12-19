"""Remote response actions: user API, agent delivery/result and WebSocket push."""

from __future__ import annotations

import asyncio
import logging
from typing import Annotated, Any

from fastapi import (
    APIRouter,
    Depends,
    HTTPException,
    Query,
    Request,
    WebSocket,
    WebSocketDisconnect,
)
from fastapi import status as http_status
from sqlalchemy.orm import Session

from app.api.deps import (
    AgentPrincipal,
    ensure_host_allowed,
    get_action_hub,
    get_agent_principal,
    get_current_user,
    require_admin,
)
from app.core.config import Settings, get_settings
from app.core.security import TokenError, decode_token
from app.db.session import SessionLocal, get_db
from app.models.agent import Agent
from app.models.alert import Alert
from app.models.response import AgentAction
from app.models.user import User
from app.schemas import (
    ActionConfirmationResponse,
    ActionConfirmRequest,
    ActionCreateRequest,
    ActionCreateResponse,
    ActionListResponse,
    ActionOut,
    AgentActionOut,
    AgentActionResultRequest,
    PendingActionsResponse,
)
from app.services.action_service import (
    ActionConflictError,
    ActionError,
    ActionNotFoundError,
    cancel_action,
    confirm_action,
    create_action,
    expire_stale_actions,
    get_action,
    issue_confirmation_token,
    list_action_rows,
    pending_actions_for_host,
    record_action_result,
)
from app.services.audit_service import (
    OUTCOME_DENIED,
    OUTCOME_FAILURE,
    OUTCOME_SUCCESS,
    client_ip,
    record_audit,
)
from app.services.ws_hub import ActionHub

logger = logging.getLogger(__name__)

router = APIRouter(prefix="/api/v1/actions", tags=["actions"])
agent_router = APIRouter(prefix="/api/v1/agents", tags=["agents"])
ws_router = APIRouter(tags=["agents"])


def _audit_failure(
    db: Session,
    *,
    action: str,
    user: User,
    request: Request,
    outcome: str,
    detail: dict[str, Any],
    resource_id: str | None = None,
    host_id: str | None = None,
    commit: bool = True,
) -> None:
    record_audit(
        db,
        action=action,
        actor=user.username,
        actor_role=user.role,
        resource_type="agent_action",
        resource_id=resource_id,
        host_id=host_id,
        outcome=outcome,
        detail=detail,
        ip=client_ip(request),
    )
    if commit:
        db.commit()


def _http_error(exc: ActionError) -> HTTPException:
    if isinstance(exc, ActionNotFoundError):
        return HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail=str(exc))
    if isinstance(exc, ActionConflictError):
        return HTTPException(status_code=http_status.HTTP_409_CONFLICT, detail=str(exc))
    return HTTPException(status_code=http_status.HTTP_400_BAD_REQUEST, detail=str(exc))


@router.get("", response_model=ActionListResponse)
def list_actions(
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    host_id: Annotated[str | None, Query(max_length=64)] = None,
    kind: Annotated[str | None, Query(max_length=32)] = None,
    status_filter: Annotated[str | None, Query(alias="status", max_length=24)] = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> ActionListResponse:
    """List response actions (newest first); expires stale ones first."""
    del user
    if expire_stale_actions(db, settings=settings):
        db.commit()
    rows, total = list_action_rows(
        db, host_id=host_id, kind=kind, status=status_filter, limit=limit, offset=offset
    )
    return ActionListResponse(
        items=[ActionOut.model_validate(row) for row in rows],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.post("", response_model=ActionCreateResponse, status_code=http_status.HTTP_201_CREATED)
def create_action_endpoint(
    body: ActionCreateRequest,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    hub: Annotated[ActionHub, Depends(get_action_hub)],
) -> ActionCreateResponse:
    """Queue a remote action; sensitive kinds return a single-use confirmation token."""
    if body.alert_id is not None:
        alert = db.get(Alert, body.alert_id)
        if alert is None:
            _audit_failure(
                db,
                action="action.create",
                user=user,
                request=request,
                outcome=OUTCOME_FAILURE,
                detail={"kind": body.kind, "host_id": body.host_id, "error": "alert not found"},
                host_id=body.host_id,
            )
            raise HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail="هشدار پیدا نشد")
        if alert.host_id != body.host_id:
            _audit_failure(
                db,
                action="action.create",
                user=user,
                request=request,
                outcome=OUTCOME_DENIED,
                detail={"kind": body.kind, "host_id": body.host_id, "error": "alert host mismatch"},
                host_id=body.host_id,
            )
            raise HTTPException(
                status_code=http_status.HTTP_400_BAD_REQUEST,
                detail="هشدار انتخاب‌شده متعلق به این Agent نیست",
            )
    try:
        action, token = create_action(
            db,
            host_id=body.host_id,
            kind=body.kind,
            params=body.params,
            requested_by=user.username,
            requested_role=user.role,
            settings=settings,
            source="manual",
            alert_id=body.alert_id,
            request_ip=client_ip(request),
        )
    except ActionError as exc:
        db.rollback()
        outcome = OUTCOME_DENIED if "disabled" in str(exc) else OUTCOME_FAILURE
        _audit_failure(
            db,
            action="action.create",
            user=user,
            request=request,
            outcome=outcome,
            detail={"kind": body.kind, "host_id": body.host_id, "error": str(exc)},
            host_id=body.host_id,
        )
        raise _http_error(exc) from exc
    db.commit()
    db.refresh(action)
    if action.status == "pending":
        hub.notify_action(action)
    return ActionCreateResponse(
        action=ActionOut.model_validate(action),
        confirmation_token=token,
        confirmation_expires_at=action.confirmation_expires_at if token else None,
    )


@router.get("/{action_id}", response_model=ActionOut)
def get_action_endpoint(
    action_id: str,
    user: Annotated[User, Depends(get_current_user)],
    db: Annotated[Session, Depends(get_db)],
) -> ActionOut:
    """Return one action with its result/error."""
    del user
    try:
        action = get_action(db, action_id)
    except ActionError as exc:
        raise _http_error(exc) from exc
    return ActionOut.model_validate(action)


@router.post("/{action_id}/confirmation-token", response_model=ActionConfirmationResponse)
def reissue_confirmation_token(
    action_id: str,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ActionConfirmationResponse:
    """Issue a fresh confirmation token for an action awaiting confirmation."""
    try:
        action = get_action(db, action_id)
        token, expires_at = issue_confirmation_token(db, action, settings=settings)
    except ActionError as exc:
        db.rollback()
        _audit_failure(
            db,
            action="action.confirmation_token",
            user=user,
            request=request,
            outcome=OUTCOME_FAILURE,
            detail={"error": str(exc)},
            resource_id=action_id,
        )
        raise _http_error(exc) from exc
    record_audit(
        db,
        action="action.confirmation_token",
        actor=user.username,
        actor_role=user.role,
        resource_type="agent_action",
        resource_id=action.id,
        host_id=action.host_id,
        detail={"kind": action.kind},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(action)
    return ActionConfirmationResponse(
        action=ActionOut.model_validate(action),
        confirmation_token=token,
        confirmation_expires_at=expires_at,
    )


@router.post("/{action_id}/confirm", response_model=ActionOut)
def confirm_action_endpoint(
    action_id: str,
    body: ActionConfirmRequest,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
    hub: Annotated[ActionHub, Depends(get_action_hub)],
) -> ActionOut:
    """Second step of two-step confirmation: verify the single-use token."""
    action = db.get(AgentAction, action_id)
    if action is None:
        _audit_failure(
            db,
            action="action.confirm",
            user=user,
            request=request,
            outcome=OUTCOME_FAILURE,
            detail={"error": "action not found"},
            resource_id=action_id,
        )
        raise HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail="اقدام پیدا نشد")
    try:
        confirm_action(
            db,
            action,
            token=body.token,
            user=user.username,
            role=user.role,
            settings=settings,
        )
    except ActionError as exc:
        record_audit(
            db,
            action="action.confirm",
            actor=user.username,
            actor_role=user.role,
            resource_type="agent_action",
            resource_id=action.id,
            host_id=action.host_id,
            outcome=OUTCOME_FAILURE,
            detail={"kind": action.kind, "error": str(exc)},
            ip=client_ip(request),
        )
        db.commit()
        raise _http_error(exc) from exc
    record_audit(
        db,
        action="action.confirm",
        actor=user.username,
        actor_role=user.role,
        resource_type="agent_action",
        resource_id=action.id,
        host_id=action.host_id,
        outcome=OUTCOME_SUCCESS,
        detail={"kind": action.kind, "requested_by": action.requested_by},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(action)
    hub.notify_action(action)
    return ActionOut.model_validate(action)


@router.post("/{action_id}/cancel", response_model=ActionOut)
def cancel_action_endpoint(
    action_id: str,
    request: Request,
    user: Annotated[User, Depends(require_admin)],
    db: Annotated[Session, Depends(get_db)],
) -> ActionOut:
    """Cancel an action that has not been delivered/completed yet."""
    try:
        action = get_action(db, action_id)
        cancel_action(db, action, user=user.username)
    except ActionError as exc:
        db.rollback()
        _audit_failure(
            db,
            action="action.cancel",
            user=user,
            request=request,
            outcome=OUTCOME_FAILURE,
            detail={"error": str(exc)},
            resource_id=action_id,
        )
        raise _http_error(exc) from exc
    record_audit(
        db,
        action="action.cancel",
        actor=user.username,
        actor_role=user.role,
        resource_type="agent_action",
        resource_id=action.id,
        host_id=action.host_id,
        detail={"kind": action.kind},
        ip=client_ip(request),
    )
    db.commit()
    db.refresh(action)
    return ActionOut.model_validate(action)


@agent_router.get("/{host_id}/actions/pending", response_model=PendingActionsResponse)
def agent_pending_actions(
    host_id: str,
    principal: Annotated[AgentPrincipal, Depends(get_agent_principal)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> PendingActionsResponse:
    """Deliver queued actions to the agent (marks them delivered)."""
    ensure_host_allowed(principal, host_id)
    if db.get(Agent, host_id) is None:
        raise HTTPException(status_code=http_status.HTTP_404_NOT_FOUND, detail="Agent پیدا نشد")
    rows = pending_actions_for_host(db, host_id=host_id, settings=settings)
    db.commit()
    return PendingActionsResponse(
        host_id=host_id,
        actions=[
            AgentActionOut(
                id=row.id,
                kind=row.kind,
                params=dict(row.params or {}),
                alert_id=row.alert_id,
                playbook_id=row.playbook_id,
                created_at=row.created_at,
                expires_at=row.expires_at,
            )
            for row in rows
        ],
    )


@agent_router.post("/{host_id}/actions/{action_id}/result", response_model=ActionOut)
def agent_action_result(
    host_id: str,
    action_id: str,
    body: AgentActionResultRequest,
    principal: Annotated[AgentPrincipal, Depends(get_agent_principal)],
    db: Annotated[Session, Depends(get_db)],
    settings: Annotated[Settings, Depends(get_settings)],
) -> ActionOut:
    """Persist the agent's execution result for a delivered action."""
    ensure_host_allowed(principal, host_id)
    try:
        action = get_action(db, action_id)
        record_action_result(
            db,
            action,
            status=body.status,
            result=body.result,
            error=body.error,
            settings=settings,
            host_id=host_id,
        )
    except ActionError as exc:
        db.rollback()
        raise _http_error(exc) from exc
    db.commit()
    db.refresh(action)
    return ActionOut.model_validate(action)


def _ws_bearer(authorization: str | None) -> str | None:
    if not authorization:
        return None
    scheme, _, token = authorization.partition(" ")
    if scheme.lower() != "bearer" or not token.strip():
        return None
    return token.strip()


def _apply_ws_result(host_id: str, message: dict[str, Any], settings: Settings) -> dict[str, Any]:
    """Persist an action result received over an agent WebSocket."""
    action_id = message.get("action_id")
    result_status = message.get("status")
    if not isinstance(action_id, str) or result_status not in ("completed", "failed"):
        return {
            "type": "error",
            "detail": "result messages require action_id and status completed|failed",
        }
    result = message.get("result") if isinstance(message.get("result"), dict) else {}
    error = message.get("error") if isinstance(message.get("error"), str) else None
    with SessionLocal() as db:
        action = db.get(AgentAction, action_id)
        if action is None:
            return {
                "type": "result_ack",
                "action_id": action_id,
                "ok": False,
                "detail": "not found",
            }
        try:
            record_action_result(
                db,
                action,
                status=result_status,
                result=result,
                error=error,
                settings=settings,
                host_id=host_id,
            )
            db.commit()
        except ActionError as exc:
            db.rollback()
            return {"type": "result_ack", "action_id": action_id, "ok": False, "detail": str(exc)}
        return {
            "type": "result_ack",
            "action_id": action_id,
            "ok": True,
            "status": action.status,
        }


@ws_router.websocket("/api/v1/ws/agents/{host_id}")
async def agent_command_ws(
    websocket: WebSocket,
    host_id: str,
    token: Annotated[str | None, Query(max_length=2048)] = None,
) -> None:
    """Real-time command channel for agents authenticated with an agent JWT."""
    settings: Settings = websocket.app.state.settings
    hub: ActionHub = websocket.app.state.action_hub
    raw_token = token or _ws_bearer(websocket.headers.get("authorization"))
    if not raw_token:
        await websocket.close(code=4401)
        return
    try:
        payload = decode_token(raw_token)
    except TokenError:
        await websocket.close(code=4401)
        return
    if payload.get("scope") != "agent" or str(payload.get("host_id") or "") != host_id:
        await websocket.close(code=4403)
        return
    with SessionLocal() as db:
        if db.get(Agent, host_id) is None:
            await websocket.close(code=4404)
            return
        pending = pending_actions_for_host(
            db, host_id=host_id, settings=settings, mark_delivered=False
        )
        db.commit()
        pending_count = len(pending)

    await websocket.accept()
    await hub.register(host_id, websocket)
    try:
        await websocket.send_json(
            {"type": "connected", "host_id": host_id, "pending_actions": pending_count}
        )
        while True:
            try:
                message = await websocket.receive_json()
            except ValueError:
                await websocket.send_json({"type": "error", "detail": "invalid JSON message"})
                continue
            if not isinstance(message, dict):
                await websocket.send_json({"type": "error", "detail": "message must be an object"})
                continue
            message_type = message.get("type")
            if message_type == "ping":
                await websocket.send_json({"type": "pong"})
            elif message_type == "result":
                reply = await asyncio.to_thread(_apply_ws_result, host_id, message, settings)
                await websocket.send_json(reply)
            else:
                await websocket.send_json({"type": "error", "detail": "unsupported message type"})
    except WebSocketDisconnect:
        pass
    finally:
        hub.unregister(host_id, websocket)
        logger.info(
            "Agent websocket closed",
            extra={"extra_fields": {"host_id": host_id}},
        )


__all__ = ["agent_router", "router", "ws_router"]
