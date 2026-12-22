"""Role-based access control (RBAC) permission matrix (Phase 5).

The matrix is intentionally centralised and declarative so the API, the
frontend and the audit report all agree on which role may do what.
"""

from __future__ import annotations

from typing import Final

ROLES: Final[tuple[str, ...]] = ("admin", "analyst", "auditor", "viewer")

PERMISSIONS: Final[tuple[str, ...]] = (
    "agents.read",
    "events.read",
    "alerts.read",
    "alerts.ack",
    "rules.read",
    "rules.write",
    "playbooks.read",
    "playbooks.write",
    "playbooks.run",
    "actions.read",
    "actions.request",
    "actions.approve",
    "ai.use",
    "audit.read",
    "stats.read",
    "threat_intel.read",
    "threat_intel.manage",
    "yara.read",
    "yara.write",
    "yara.scan",
    "compliance.read",
    "compliance.generate",
    "mitre.read",
    "rbac.read",
    "rbac.manage",
    "tenants.read",
    "tenants.manage",
)

_READ_ONLY: Final[frozenset[str]] = frozenset(
    {
        "agents.read",
        "events.read",
        "alerts.read",
        "rules.read",
        "playbooks.read",
        "actions.read",
        "stats.read",
        "threat_intel.read",
        "yara.read",
        "compliance.read",
        "mitre.read",
    }
)

ROLE_PERMISSIONS: Final[dict[str, frozenset[str]]] = {
    "admin": frozenset(PERMISSIONS),
    "analyst": _READ_ONLY | {"ai.use", "yara.scan"},
    "auditor": _READ_ONLY | {"audit.read", "rbac.read", "tenants.read", "compliance.generate"},
    "viewer": frozenset(
        {
            "agents.read",
            "events.read",
            "alerts.read",
            "rules.read",
            "stats.read",
            "mitre.read",
        }
    ),
}

ROLE_DESCRIPTIONS: Final[dict[str, str]] = {
    "admin": "Full platform administration including response actions and user management",
    "analyst": "Read-only security monitoring plus AI assistant and YARA content scanning",
    "auditor": "Read-only access to telemetry, audit trail, compliance reports and access metadata",
    "viewer": "Minimal read-only dashboard visibility",
}


def normalize_role(role: str | None) -> str:
    """Return a lower-cased role name (unknown roles map to ``viewer``)."""
    value = (role or "").strip().lower()
    return value if value in ROLE_PERMISSIONS else "viewer"


def permissions_for_role(role: str | None) -> frozenset[str]:
    """Return the permission set granted to ``role``."""
    return ROLE_PERMISSIONS.get(normalize_role(role), frozenset())


def has_permission(role: str | None, permission: str) -> bool:
    """Return True when the role grants ``permission``."""
    return permission in permissions_for_role(role)


def permission_matrix() -> dict[str, list[str]]:
    """Serialisable role -> sorted permissions mapping."""
    return {role: sorted(ROLE_PERMISSIONS[role]) for role in ROLES}


__all__ = [
    "PERMISSIONS",
    "ROLE_DESCRIPTIONS",
    "ROLE_PERMISSIONS",
    "ROLES",
    "has_permission",
    "normalize_role",
    "permission_matrix",
    "permissions_for_role",
]
