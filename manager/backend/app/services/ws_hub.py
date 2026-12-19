"""In-process WebSocket hub pushing response actions to connected agents."""

from __future__ import annotations

import asyncio
import logging
from typing import Any

from fastapi import WebSocket

logger = logging.getLogger(__name__)


class ActionHub:
    """Track agent WebSocket connections per host and broadcast JSON payloads."""

    def __init__(self) -> None:
        self._connections: dict[str, set[WebSocket]] = {}
        self._loop: asyncio.AbstractEventLoop | None = None

    def bind_loop(self, loop: asyncio.AbstractEventLoop | None) -> None:
        """Remember the app event loop so sync code can schedule broadcasts."""
        self._loop = loop

    def connection_count(self, host_id: str | None = None) -> int:
        """Number of live agent sockets (optionally for one host)."""
        if host_id is None:
            return sum(len(items) for items in self._connections.values())
        return len(self._connections.get(host_id, ()))

    async def register(self, host_id: str, websocket: WebSocket) -> None:
        self._connections.setdefault(host_id, set()).add(websocket)

    def unregister(self, host_id: str, websocket: WebSocket) -> None:
        bucket = self._connections.get(host_id)
        if not bucket:
            return
        bucket.discard(websocket)
        if not bucket:
            self._connections.pop(host_id, None)

    async def send_json(self, host_id: str, payload: dict[str, Any]) -> None:
        """Send ``payload`` to every socket registered for ``host_id``."""
        for ws in list(self._connections.get(host_id, ())):
            try:
                await ws.send_json(payload)
            except Exception:  # pragma: no cover - dead sockets are dropped
                self.unregister(host_id, ws)

    def notify(self, host_id: str, payload: dict[str, Any]) -> None:
        """Thread-safe fire-and-forget broadcast from sync endpoints/threads."""
        loop = self._loop
        if loop is None or loop.is_closed() or self.connection_count(host_id) == 0:
            return
        try:
            asyncio.run_coroutine_threadsafe(self.send_json(host_id, payload), loop)
        except RuntimeError:  # pragma: no cover - loop shutting down
            logger.debug("Action hub loop unavailable; skipping websocket push")

    def notify_action(self, action: Any) -> None:
        """Push one newly queued :class:`AgentAction` snapshot to its host."""
        from app.services.action_service import action_snapshot

        self.notify(action.host_id, {"type": "action", "action": action_snapshot(action)})


__all__ = ["ActionHub"]
