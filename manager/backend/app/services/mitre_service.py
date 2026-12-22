"""MITRE ATT&CK technique catalog and mapping for Sentinel alerts/events (Phase 5)."""

from __future__ import annotations

from collections import Counter
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models.agent import Agent
from app.models.alert import Alert

TECHNIQUES: dict[str, dict[str, str]] = {
    "T1059": {
        "name": "Command and Scripting Interpreter",
        "tactic": "Execution",
        "description": "Adversaries abuse command and script interpreters to execute commands.",
    },
    "T1204": {
        "name": "User Execution",
        "tactic": "Execution",
        "description": "Adversaries rely on a user to execute malicious content.",
    },
    "T1105": {
        "name": "Ingress Tool Transfer",
        "tactic": "Command and Control",
        "description": "Adversaries transfer tools or files from an external system.",
    },
    "T1565.001": {
        "name": "Stored Data Manipulation",
        "tactic": "Impact",
        "description": "Adversaries insert, delete or modify data stored on a system.",
    },
    "T1595": {
        "name": "Active Scanning",
        "tactic": "Reconnaissance",
        "description": "Adversaries probe victim infrastructure to gather information.",
    },
    "T1046": {
        "name": "Network Service Discovery",
        "tactic": "Discovery",
        "description": "Adversaries enumerate network services running on remote hosts.",
    },
    "T1048": {
        "name": "Exfiltration Over Alternative Protocol",
        "tactic": "Exfiltration",
        "description": "Adversaries exfiltrate data over a different protocol than the C2 channel.",
    },
    "T1078": {
        "name": "Valid Accounts",
        "tactic": "Initial Access",
        "description": "Adversaries obtain and abuse credentials of existing accounts.",
    },
    "T1052.001": {
        "name": "Exfiltration over USB",
        "tactic": "Exfiltration",
        "description": "Adversaries exfiltrate data to a physical USB device.",
    },
    "T1091": {
        "name": "Replication Through Removable Media",
        "tactic": "Initial Access",
        "description": "Adversaries move malware onto removable media and execute it.",
    },
    "T1567": {
        "name": "Exfiltration Over Web Service",
        "tactic": "Exfiltration",
        "description": "Adversaries exfiltrate data to a web service they control.",
    },
    "T1071.004": {
        "name": "DNS",
        "tactic": "Command and Control",
        "description": "Adversaries use DNS application-layer protocol for C2 or exfiltration.",
    },
    "T1568": {
        "name": "Dynamic Resolution",
        "tactic": "Command and Control",
        "description": "Adversaries dynamically resolve C2 infrastructure via DNS.",
    },
    "T1110": {
        "name": "Brute Force",
        "tactic": "Credential Access",
        "description": "Adversaries guess passwords or keys through brute force.",
    },
    "T1486": {
        "name": "Data Encrypted for Impact",
        "tactic": "Impact",
        "description": "Adversaries encrypt data on target systems to disrupt availability.",
    },
    "T1055": {
        "name": "Process Injection",
        "tactic": "Defense Evasion",
        "description": "Adversaries inject code into processes to evade defenses.",
    },
}

MAPPING: dict[str, tuple[str, ...]] = {
    "process.suspicious": ("T1059", "T1204", "T1105"),
    "fim.event": ("T1565.001",),
    "honeypot.touch": ("T1595", "T1046"),
    "network.connection": ("T1046",),
    "network.sample": ("T1048",),
    "policy.violation": ("T1078",),
    "usb.device": ("T1091", "T1052.001"),
    "dlp.violation": ("T1567", "T1048"),
    "dns.anomaly": ("T1071.004", "T1568"),
    "dns.query": ("T1071.004",),
    "SENSITIVE_FILE_CHANGE": ("T1565.001",),
    "FIM_VIOLATION": ("T1565.001",),
    "SUSPICIOUS_PROC": ("T1059", "T1204"),
    "HONEYPOT_TOUCHED": ("T1595", "T1046"),
    "PORT_SCAN": ("T1046",),
    "TRAFFIC_SPIKE": ("T1048",),
    "TRAFFIC_ANOMALY": ("T1048",),
    "PANEL_ACCESS_ATTEMPT": ("T1078",),
    "USB_DEVICE": ("T1091", "T1052.001"),
    "DLP_VIOLATION": ("T1567", "T1048"),
    "DNS_ANOMALY": ("T1071.004", "T1568"),
    "RANSOMWARE": ("T1486",),
}


def technique_details(technique_id: str) -> dict[str, str]:
    """Return technique metadata or a generated placeholder for unknown ids."""
    info = TECHNIQUES.get(technique_id)
    if info is None:
        return {
            "id": technique_id,
            "name": technique_id,
            "tactic": "Unknown",
            "description": "",
        }
    return {"id": technique_id, **info}


def techniques_for(key: str) -> list[dict[str, str]]:
    """Return mapped technique details for an event type or alert category."""
    ids = MAPPING.get(key, MAPPING.get(key.upper(), ()))
    return [technique_details(technique_id) for technique_id in ids]


def map_alert(category: str, detail: dict[str, Any] | None = None) -> list[dict[str, str]]:
    """Map an alert category to techniques, falling back to detail hints."""
    techniques = techniques_for(category)
    if techniques:
        return techniques
    hint = str((detail or {}).get("event_type") or "")
    return techniques_for(hint) if hint else []


def catalog() -> list[dict[str, Any]]:
    """Return the full event/alert key to technique mapping."""
    return [{"key": key, "techniques": techniques_for(key)} for key in MAPPING]


def summary(db: Session, *, tenant_id: str | None = None) -> dict[str, Any]:
    """Compute ATT&CK coverage statistics over stored alerts."""
    query = select(Alert)
    if tenant_id:
        query = query.join(Agent, Alert.host_id == Agent.id).where(Agent.tenant_id == tenant_id)
    alerts = list(db.scalars(query))
    tactic_counts: Counter[str] = Counter()
    technique_counts: Counter[str] = Counter()
    mapped_alerts = 0
    for alert in alerts:
        techniques = map_alert(
            alert.category, alert.detail if isinstance(alert.detail, dict) else {}
        )
        if techniques:
            mapped_alerts += 1
        for technique in techniques:
            technique_counts[technique["id"]] += 1
            tactic_counts[technique["tactic"]] += 1
    total = len(alerts)
    coverage = round((mapped_alerts / total) * 100, 2) if total else 0.0
    technique_list = []
    for technique_id, count in technique_counts.most_common():
        details = technique_details(technique_id)
        technique_list.append({**details, "count": count})
    return {
        "total_alerts": total,
        "mapped_alerts": mapped_alerts,
        "coverage_percent": coverage,
        "tactics": dict(tactic_counts),
        "techniques": technique_list,
        "catalog": catalog(),
    }


__all__ = [
    "MAPPING",
    "TECHNIQUES",
    "catalog",
    "map_alert",
    "summary",
    "technique_details",
    "techniques_for",
]
