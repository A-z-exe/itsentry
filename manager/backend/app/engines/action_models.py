"""Validation and template rendering for remote response action parameters."""

from __future__ import annotations

import re
from typing import Any

ACTION_KINDS: tuple[str, ...] = (
    "kill_process",
    "network_isolate",
    "network_restore",
    "screen_capture",
    "quarantine_file",
    "restore_file",
)

SENSITIVE_ACTION_KINDS: frozenset[str] = frozenset(
    {"kill_process", "network_isolate", "quarantine_file", "screen_capture"}
)

# Windows PID 4 is the System process and low PIDs are critical on POSIX.
MIN_PROCESS_PID = 4
MAX_ACTION_PARAM_STR = 1024
_SCREEN_FORMATS = {"png", "jpeg"}
_TEMPLATE = re.compile(r"\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}")
_FULL_TEMPLATE = re.compile(r"^\{\{\s*([A-Za-z0-9_.\-]+)\s*\}\}$")
_MAX_TEMPLATE_DEPTH = 8


class ActionParamError(ValueError):
    """Raised when action kind or parameters are invalid."""


def _require_int(value: Any, name: str, minimum: int, maximum: int) -> int:
    if isinstance(value, bool):
        raise ActionParamError(f"{name} must be an integer")
    if isinstance(value, str) and value.strip().lstrip("-").isdigit():
        value = int(value.strip())
    if not isinstance(value, int):
        raise ActionParamError(f"{name} must be an integer")
    if not minimum <= value <= maximum:
        raise ActionParamError(f"{name} must be between {minimum} and {maximum}")
    return value


def _require_str(value: Any, name: str, max_length: int = MAX_ACTION_PARAM_STR) -> str:
    if not isinstance(value, str) or not value.strip():
        raise ActionParamError(f"{name} must be a non-empty string")
    cleaned = value.strip()
    if len(cleaned) > max_length:
        raise ActionParamError(f"{name} exceeds {max_length} characters")
    return cleaned


def validate_action_params(kind: str, params: dict[str, Any] | None) -> dict[str, Any]:
    """Validate and normalise parameters for one action kind.

    Raises :class:`ActionParamError` on unknown kinds or malformed parameters.
    """
    if kind not in ACTION_KINDS:
        raise ActionParamError(f"unknown action kind: {kind}")
    if params is not None and not isinstance(params, dict):
        raise ActionParamError("params must be an object")
    raw = dict(params or {})

    if kind == "kill_process":
        if "pid" not in raw:
            raise ActionParamError("kill_process requires pid")
        clean: dict[str, Any] = {
            "pid": _require_int(raw["pid"], "pid", MIN_PROCESS_PID, 2_147_483_647),
        }
        if raw.get("name") is not None:
            clean["name"] = _require_str(raw["name"], "name", 255)
        if "force" in raw:
            clean["force"] = bool(raw["force"])
        return clean

    if kind == "network_isolate":
        clean = {}
        if "allow_manager" in raw:
            clean["allow_manager"] = bool(raw["allow_manager"])
        if raw.get("reason") is not None:
            clean["reason"] = _require_str(raw["reason"], "reason", 255)
        return clean

    if kind in {"network_restore", "screen_capture", "restore_file"}:
        if kind == "screen_capture":
            clean = {}
            if "monitor" in raw:
                clean["monitor"] = _require_int(raw["monitor"], "monitor", 0, 16)
            if "format" in raw:
                fmt = _require_str(raw["format"], "format", 8).lower()
                if fmt not in _SCREEN_FORMATS:
                    raise ActionParamError("format must be png or jpeg")
                clean["format"] = fmt
            if "max_width" in raw:
                clean["max_width"] = _require_int(raw["max_width"], "max_width", 64, 16384)
            return clean
        if kind == "restore_file":
            if "quarantine_id" not in raw:
                raise ActionParamError("restore_file requires quarantine_id")
            return {"quarantine_id": _require_str(raw["quarantine_id"], "quarantine_id", 128)}
        return {}

    if kind == "quarantine_file":
        if "path" not in raw:
            raise ActionParamError("quarantine_file requires path")
        path = _require_str(raw["path"], "path", 1024)
        if "\x00" in path:
            raise ActionParamError("path contains a NUL byte")
        clean = {"path": path}
        if raw.get("reason") is not None:
            clean["reason"] = _require_str(raw["reason"], "reason", 255)
        return clean

    raise ActionParamError(f"unknown action kind: {kind}")  # pragma: no cover


def _has_template(value: Any) -> bool:
    if isinstance(value, str):
        return bool(_TEMPLATE.search(value))
    if isinstance(value, dict):
        return any(_has_template(item) for item in value.values())
    if isinstance(value, list):
        return any(_has_template(item) for item in value)
    return False


def validate_template_params(kind: str, params: dict[str, Any] | None) -> dict[str, Any]:
    """Validate playbook action params, allowing ``{{placeholder}}`` values."""
    raw = params or {}
    if not isinstance(raw, dict):
        raise ActionParamError("params must be an object")
    if kind not in ACTION_KINDS:
        raise ActionParamError(f"unknown action kind: {kind}")
    if not _has_template(raw):
        return validate_action_params(kind, raw)
    # Validate structural keys without resolving templates.
    probe: dict[str, Any] = {}
    for key, value in raw.items():
        if isinstance(value, str) and _TEMPLATE.search(value):
            probe[key] = "template"
        else:
            probe[key] = value
    try:
        return validate_action_params(kind, probe)
    except ActionParamError:
        # Placeholder values may legitimately fail type checks (e.g. pid); only
        # verify that required keys exist for the kind.
        required = {
            "kill_process": {"pid"},
            "quarantine_file": {"path"},
            "restore_file": {"quarantine_id"},
        }.get(kind, set())
        missing = required - set(raw)
        if missing:
            raise ActionParamError(f"{kind} requires {', '.join(sorted(missing))}") from None
        return dict(raw)


def _resolve_path(context: dict[str, Any], path: str) -> Any:
    current: Any = context
    for part in path.split("."):
        if isinstance(current, dict) and part in current:
            current = current[part]
        else:
            raise ActionParamError(f"unresolved playbook template: {path}")
    return current


def render_templates(value: Any, context: dict[str, Any], *, depth: int = 0) -> Any:
    """Resolve ``{{a.b}}`` placeholders in a playbook action parameter tree."""
    if depth > _MAX_TEMPLATE_DEPTH:
        raise ActionParamError("playbook template nesting is too deep")
    if isinstance(value, str):
        full = _FULL_TEMPLATE.match(value)
        if full:
            return _resolve_path(context, full.group(1))
        if "{{" in value:
            return _TEMPLATE.sub(lambda match: str(_resolve_path(context, match.group(1))), value)
        return value
    if isinstance(value, dict):
        return {
            key: render_templates(item, context, depth=depth + 1) for key, item in value.items()
        }
    if isinstance(value, list):
        return [render_templates(item, context, depth=depth + 1) for item in value]
    return value


__all__ = [
    "ACTION_KINDS",
    "MIN_PROCESS_PID",
    "SENSITIVE_ACTION_KINDS",
    "ActionParamError",
    "render_templates",
    "validate_action_params",
    "validate_template_params",
]
