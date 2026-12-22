"""Compliance summaries and a dependency-free PDF report writer (Phase 5).

Reports cover ISO/IEC 27001:2022 and GDPR using live platform metrics. The PDF
writer implements just enough of PDF 1.4 (Helvetica core fonts + text pages)
to avoid native dependencies such as ReportLab.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime
from typing import Any

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.utils import normalize_utc, utcnow
from app.models.advanced import YaraRule
from app.models.agent import Agent
from app.models.alert import Alert
from app.models.event import Event
from app.models.response import AuditLog
from app.models.rule import Rule
from app.models.user import User

FRAMEWORKS: dict[str, dict[str, str]] = {
    "iso27001": {
        "name": "ISO/IEC 27001:2022",
        "description": "Information security management system controls relevant to Sentinel.",
    },
    "gdpr": {
        "name": "GDPR",
        "description": (
            "EU General Data Protection Regulation security and accountability articles."
        ),
    },
}

_ISO_CONTROLS = (
    (
        "A.5.7",
        "Threat intelligence",
        "Implemented",
        "AbuseIPDB/VirusTotal enrichment with cached verdicts",
    ),
    (
        "A.5.15",
        "Access control",
        "Implemented",
        "RBAC roles, JWT authentication and permission matrix",
    ),
    (
        "A.5.24",
        "Incident management planning",
        "Implemented",
        "Alert engine, playbooks and remote response actions",
    ),
    (
        "A.5.34",
        "Privacy and PII protection",
        "Partial",
        "DLP monitoring and tenant-isolated telemetry",
    ),
    (
        "A.8.7",
        "Protection against malware",
        "Implemented",
        "Pure-Python YARA scanner with managed rules",
    ),
    (
        "A.8.9",
        "Configuration management",
        "Implemented",
        "Versioned YAML detection rules and playbooks",
    ),
    (
        "A.8.12",
        "Data leakage prevention",
        "Implemented",
        "DLP agent module inspecting removable media transfers",
    ),
    (
        "A.8.15",
        "Logging",
        "Implemented",
        "Tamper-evident-style audit trail for privileged mutations",
    ),
    (
        "A.8.16",
        "Monitoring activities",
        "Implemented",
        "EDR agent telemetry, anomaly detection and SIEM correlation",
    ),
    (
        "A.8.20",
        "Networks security",
        "Implemented",
        "Network monitoring, DNS anomaly detection and honeypots",
    ),
)

_GDPR_CONTROLS = (
    (
        "Art. 5",
        "Principles for processing personal data",
        "Partial",
        "Tenant isolation and data minimisation in payloads",
    ),
    (
        "Art. 25",
        "Data protection by design and by default",
        "Implemented",
        "Role-based access, hashed credentials, tenant scoping",
    ),
    (
        "Art. 30",
        "Records of processing activities",
        "Implemented",
        "Audit log records privileged actions with actor and IP",
    ),
    (
        "Art. 32",
        "Security of processing",
        "Implemented",
        "Detection, response and monitoring controls across endpoints",
    ),
    (
        "Art. 33",
        "Notification of a personal data breach",
        "Implemented",
        "Real-time alerting, Telegram notifications and incident reports",
    ),
    (
        "Art. 34",
        "Communication to the data subject",
        "Partial",
        "Compliance reporting supports breach documentation",
    ),
    (
        "Art. 35",
        "Data protection impact assessment",
        "Partial",
        "Risk posture metrics available in compliance summaries",
    ),
    (
        "Art. 17",
        "Right to erasure",
        "Partial",
        "Tenant lifecycle management; automated data purge is manual",
    ),
)


@dataclass
class _PdfWriter:
    """Minimal paginated text PDF writer (Helvetica / Helvetica-Bold)."""

    width: float = 595.0
    height: float = 842.0
    margin: float = 50.0
    pages: list[list[str]] = field(default_factory=list)
    _y: float = 0.0

    def __post_init__(self) -> None:
        self._new_page()

    def _new_page(self) -> None:
        self.pages.append([])
        self._y = self.height - self.margin

    def _ensure_space(self, needed: float) -> None:
        if self._y - needed < self.margin:
            self._new_page()

    @staticmethod
    def _escape(text: str) -> str:
        safe = text.encode("latin-1", errors="replace").decode("latin-1")
        return safe.replace("\\", "\\\\").replace("(", "\\(").replace(")", "\\)")

    def add_text(
        self, text: str, *, size: float = 10, bold: bool = False, leading: float | None = None
    ) -> None:
        leading = leading or size + 4
        font = "F2" if bold else "F1"
        for raw_line in str(text).split("\n"):
            chunks = _wrap_line(raw_line, 96 if size <= 10 else 80)
            for chunk in chunks:
                self._ensure_space(leading)
                self.pages[-1].append(
                    f"BT /{font} {size:.1f} Tf 1 0 0 1 {self.margin:.1f} "
                    f"{self._y:.1f} Tm ({self._escape(chunk)}) Tj ET"
                )
                self._y -= leading

    def add_space(self, amount: float = 8.0) -> None:
        self._y = max(self.margin, self._y - amount)

    def add_hr(self) -> None:
        self._ensure_space(8)
        self.pages[-1].append(
            f"0.7 w {self.margin:.1f} {self._y:.1f} m "
            f"{self.width - self.margin:.1f} {self._y:.1f} l S"
        )
        self._y -= 10

    def footer(self, label: str) -> None:
        total = len(self.pages)
        for idx, commands in enumerate(self.pages):
            commands.append(
                f"BT /F1 8 Tf 1 0 0 1 {self.margin:.1f} 24 Tm "
                f"({self._escape(label)} - Page {idx + 1} of {total}) Tj ET"
            )

    def to_bytes(self) -> bytes:
        page_count = len(self.pages)
        objects: list[bytes] = []
        font_start = 3 + 2 * page_count
        kids = " ".join(f"{3 + 2 * i} 0 R" for i in range(page_count))
        objects.append(b"<< /Type /Catalog /Pages 2 0 R >>")
        objects.append(f"<< /Type /Pages /Kids [{kids}] /Count {page_count} >>".encode("ascii"))
        for idx, commands in enumerate(self.pages):
            content_obj = 4 + 2 * idx
            objects.append(
                (
                    f"<< /Type /Page /Parent 2 0 R /MediaBox [0 0 {self.width:.0f} "
                    f"{self.height:.0f}] "
                    f"/Resources << /Font << /F1 {font_start} 0 R /F2 {font_start + 1} 0 R >> >> "
                    f"/Contents {content_obj} 0 R >>"
                ).encode("ascii")
            )
            stream = "\n".join(commands).encode("latin-1", errors="replace")
            objects.append(
                f"<< /Length {len(stream)} >>\nstream\n".encode("ascii") + stream + b"\nendstream"
            )
        objects.append(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>"
        )
        objects.append(
            b"<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold "
            b"/Encoding /WinAnsiEncoding >>"
        )

        out = bytearray(b"%PDF-1.4\n%\xe2\xe3\xcf\xd3\n")
        offsets = [0]
        for number, body in enumerate(objects, start=1):
            offsets.append(len(out))
            out.extend(f"{number} 0 obj\n".encode("ascii"))
            out.extend(body)
            out.extend(b"\nendobj\n")
        xref_pos = len(out)
        out.extend(f"xref\n0 {len(objects) + 1}\n".encode("ascii"))
        out.extend(b"0000000000 65535 f \n")
        for offset in offsets[1:]:
            out.extend(f"{offset:010d} 00000 n \n".encode("ascii"))
        out.extend(
            (
                f"trailer\n<< /Size {len(objects) + 1} /Root 1 0 R >>\n"
                f"startxref\n{xref_pos}\n%%EOF\n"
            ).encode("ascii")
        )
        return bytes(out)


def _wrap_line(line: str, width: int) -> list[str]:
    if len(line) <= width:
        return [line]
    words = line.split(" ")
    chunks: list[str] = []
    current = ""
    for word in words:
        candidate = f"{current} {word}".strip()
        if len(candidate) <= width:
            current = candidate
        else:
            if current:
                chunks.append(current)
            while len(word) > width:
                chunks.append(word[:width])
                word = word[width:]
            current = word
    if current:
        chunks.append(current)
    return chunks or [""]


def _status_literal(value: str) -> str:
    return value


def _controls_for(framework: str, settings: Settings) -> list[dict[str, str]]:
    raw = _ISO_CONTROLS if framework == "iso27001" else _GDPR_CONTROLS
    controls: list[dict[str, str]] = []
    for control_id, title, status, evidence in raw:
        if control_id == "A.5.7" and not settings.threat_intel_available:
            status = "Partial"
            evidence = (
                "Threat-intel module present; configure AbuseIPDB/VirusTotal API keys "
                "to enable providers"
            )
        controls.append(
            {
                "id": control_id,
                "title": title,
                "status": _status_literal(status).lower(),  # type: ignore[dict-item]
                "evidence": evidence,
            }
        )
    return controls


def _metrics(
    db: Session,
    *,
    since: datetime | None,
    until: datetime | None,
    tenant_id: str | None,
) -> dict[str, int]:
    def _scope(query: Any, model: Any) -> Any:
        if tenant_id and model in {Agent, Event, Alert, User}:
            if model in {Event, Alert}:
                query = query.join(Agent, model.host_id == Agent.id).where(
                    Agent.tenant_id == tenant_id
                )
            else:
                query = query.where(model.tenant_id == tenant_id)
        return query

    event_filters = []
    alert_filters = []
    audit_filters = []
    since_utc = normalize_utc(since) if since else None
    until_utc = normalize_utc(until) if until else None
    for column, bucket in (
        (Event.ts, event_filters),
        (Alert.ts, alert_filters),
        (AuditLog.ts, audit_filters),
    ):
        if since_utc is not None:
            bucket.append(column >= since_utc)
        if until_utc is not None:
            bucket.append(column <= until_utc)

    def _count(model: Any, *filters: Any) -> int:
        query = _scope(select(func.count()).select_from(model), model).where(*filters)
        return int(db.scalar(query) or 0)

    open_filters = [Alert.acknowledged.is_(False), *alert_filters]
    return {
        "agents": _count(Agent),
        "events": _count(Event, *event_filters),
        "alerts": _count(Alert, *alert_filters),
        "open_alerts": _count(Alert, *open_filters),
        "audit_events": int(
            db.scalar(select(func.count()).select_from(AuditLog).where(*audit_filters)) or 0
        ),
        "rules": int(db.scalar(select(func.count()).select_from(Rule)) or 0),
        "yara_rules": int(db.scalar(select(func.count()).select_from(YaraRule)) or 0),
        "users": _count(User),
    }


def compliance_summary(
    db: Session,
    settings: Settings,
    *,
    framework: str,
    since: datetime | None = None,
    until: datetime | None = None,
    tenant_id: str | None = None,
) -> dict[str, Any]:
    """Build a compliance summary with controls and live metrics."""
    resolved = framework if framework in FRAMEWORKS else "iso27001"
    controls = _controls_for(resolved, settings)
    applicable = [c for c in controls if c["status"] != "not_applicable"]
    points = sum(1.0 if c["status"] == "implemented" else 0.5 for c in applicable)
    score = int(round((points / len(applicable)) * 100)) if applicable else 0
    return {
        "framework": resolved,
        "framework_name": FRAMEWORKS[resolved]["name"],
        "organization": settings.compliance_org_name,
        "generated_at": utcnow(),
        "controls": controls,
        "metrics": _metrics(db, since=since, until=until, tenant_id=tenant_id),
        "compliance_score": score,
    }


def build_compliance_pdf(summary: dict[str, Any]) -> bytes:
    """Render a compliance summary dictionary as a valid PDF document."""
    writer = _PdfWriter()
    writer.add_text(summary["organization"], size=18, bold=True)
    writer.add_text(f"{summary['framework_name']} Compliance Report", size=14, bold=True)
    generated = summary["generated_at"].strftime("%Y-%m-%d %H:%M:%S UTC")
    writer.add_text(f"Generated: {generated}")
    writer.add_text(f"Overall compliance score: {summary['compliance_score']}%")
    writer.add_hr()

    writer.add_text("1. Executive metrics", size=12, bold=True)
    metrics = summary["metrics"]
    for key in (
        "agents",
        "events",
        "alerts",
        "open_alerts",
        "audit_events",
        "rules",
        "yara_rules",
        "users",
    ):
        label = key.replace("_", " ").title()
        writer.add_text(f"  - {label}: {metrics[key]}")
    writer.add_space(6)

    writer.add_text("2. Control assessment", size=12, bold=True)
    for control in summary["controls"]:
        writer.add_text(
            f"[{control['status'].replace('_', ' ').upper()}] {control['id']} - {control['title']}",
            size=10,
            bold=True,
        )
        writer.add_text(f"    Evidence: {control['evidence']}", size=9)
        writer.add_space(2)
    writer.add_space(4)

    writer.add_text("3. Scope and methodology", size=12, bold=True)
    writer.add_text(
        "Metrics are calculated from the Sentinel Manager database at generation time. "
        "Control statuses combine implemented platform capabilities with configuration "
        "checks (for example threat-intelligence provider keys). Partial controls require "
        "organisation-specific processes outside the platform."
    )
    writer.add_text(
        "This report is generated automatically and supports audit preparation; it does "
        "not constitute a formal certification."
    )
    writer.footer(f"{summary['organization']} - {summary['framework_name']} Compliance Report")
    return writer.to_bytes()


__all__ = [
    "FRAMEWORKS",
    "build_compliance_pdf",
    "compliance_summary",
]
