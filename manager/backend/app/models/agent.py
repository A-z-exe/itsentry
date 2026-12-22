"""Monitored endpoint (agent) model."""

from datetime import datetime

from sqlalchemy import Boolean, DateTime, ForeignKey, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.utils import utcnow
from app.db.base import Base


class Agent(Base):
    """A monitored host running the Sentinel agent."""

    __tablename__ = "agents"

    id: Mapped[str] = mapped_column(String(64), primary_key=True)
    tenant_id: Mapped[str] = mapped_column(
        String(64),
        ForeignKey("tenants.id", ondelete="RESTRICT"),
        nullable=False,
        default="default",
        server_default="default",
        index=True,
    )
    machine: Mapped[str] = mapped_column(String(255), nullable=False, default="")
    os: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    os_ver: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    user: Mapped[str | None] = mapped_column(String(128), nullable=True)
    agent_version: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    first_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_seen: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    is_online: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
