"""Audit log با زنجیره hash — رکورد بعدی hash رکورد قبلی را می‌گیرد؛ دستکاری ردّپذیر است."""

import hashlib
import json
from datetime import datetime

from sqlalchemy import func

from .db import Session
from .models import AuditRow


def record(action: str, detail: dict | str) -> str:
    with Session() as s:
        last = s.query(AuditRow).order_by(AuditRow.id.desc()).first()
        prev_hash = last.row_hash if last else "GENESIS"
        if isinstance(detail, dict):
            detail = json.dumps(detail, ensure_ascii=False, sort_keys=True)
        ts = datetime.utcnow().isoformat()
        payload = f"{prev_hash}|{ts}|{action}|{detail}"
        row_hash = hashlib.sha256(payload.encode()).hexdigest()
        row = AuditRow(
            action=action,
            detail=detail,
            prev_hash=prev_hash,
            row_hash=row_hash,
            ts=datetime.utcnow(),
        )
        s.add(row)
        s.commit()
        return row_hash


def verify_chain() -> tuple[bool, int]:
    """بازبینی کامل زنجیره (برای audit خودِ سرور)."""
    with Session() as s:
        rows = s.query(AuditRow).order_by(AuditRow.id).all()
        prev = "GENESIS"
        for r in rows:
            payload = f"{r.prev_hash}|{r.ts.isoformat()}|{r.action}|{r.detail}"
            if hashlib.sha256(payload.encode()).hexdigest() != r.row_hash or r.prev_hash != prev:
                return False, r.id
            prev = r.row_hash
        return True, len(rows)
