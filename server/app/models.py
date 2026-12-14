import json
from datetime import datetime

from sqlalchemy import Column, DateTime, Integer, String, Text

from .db import Base


class Host(Base):
    __tablename__ = "hosts"

    id = Column(String, primary_key=True)          # host_id
    machine = Column(String)
    os = Column(String)
    user = Column(String)
    ip = Column(String)
    last_seen = Column(DateTime, default=datetime.utcnow)
    is_online = Column(Integer, default=0)


class EventRow(Base):
    __tablename__ = "events"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(DateTime, default=datetime.utcnow, index=True)
    host_id = Column(String, index=True)
    type = Column(String, index=True)
    payload = Column(Text)                          # raw JSON


class Alert(Base):
    __tablename__ = "alerts"

    id = Column(String, primary_key=True)           # ALT-YYYYMMDD-NNN
    ts = Column(DateTime, default=datetime.utcnow)
    severity = Column(String)
    category = Column(String, index=True)
    host_id = Column(String, index=True)
    user = Column(String)
    detail = Column(Text)
    ai_summary = Column(Text)
    acknowledged = Column(Integer, default=0)


class Canary(Base):
    __tablename__ = "canaries"

    token = Column(String, primary_key=True)
    path = Column(String)
    host_id = Column(String, index=True)
    planted_ts = Column(DateTime, default=datetime.utcnow)


class AuditRow(Base):
    __tablename__ = "audit_log"

    id = Column(Integer, primary_key=True, autoincrement=True)
    ts = Column(DateTime, default=datetime.utcnow)
    action = Column(String)
    detail = Column(Text)
    prev_hash = Column(String)
    row_hash = Column(String)


def alert_to_dict(a: Alert) -> dict:
    return {
        "id": a.id,
        "ts": a.ts.isoformat(),
        "severity": a.severity,
        "category": a.category,
        "host_id": a.host_id,
        "user": a.user,
        "detail": json.loads(a.detail) if a.detail else {},
        "ai_summary": a.ai_summary,
        "acknowledged": bool(a.acknowledged),
    }
