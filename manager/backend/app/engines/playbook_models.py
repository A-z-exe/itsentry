"""Pydantic models and YAML/JSON (de)serialization for response playbooks."""

from __future__ import annotations

import json
import re
from collections.abc import Sequence
from pathlib import Path
from typing import Any, Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from app.engines.action_models import ActionParamError, validate_template_params

DEFAULT_PLAYBOOKS_PATH = Path(__file__).with_name("default_playbooks.yaml")

PLAYBOOK_ID_PATTERN = re.compile(r"^[a-z][a-z0-9_-]{1,63}$")
SEVERITIES = ("critical", "high", "medium", "warning", "low")

ActionKind = Literal[
    "kill_process",
    "network_isolate",
    "network_restore",
    "screen_capture",
    "quarantine_file",
    "restore_file",
]


class ActionSpec(BaseModel):
    """One action step inside a playbook (params may contain templates)."""

    model_config = ConfigDict(extra="forbid")

    kind: ActionKind
    params: dict[str, Any] = Field(default_factory=dict)

    @model_validator(mode="after")
    def _validate_params(self) -> ActionSpec:
        try:
            self.params = validate_template_params(self.kind, self.params)
        except ActionParamError as exc:
            raise ValueError(str(exc)) from exc
        return self


class PlaybookTrigger(BaseModel):
    """Alert conditions that trigger a playbook (empty list = any)."""

    model_config = ConfigDict(extra="forbid")

    categories: list[str] = Field(default_factory=list)
    severities: list[str] = Field(default_factory=list)

    @field_validator("categories", "severities", mode="before")
    @classmethod
    def _coerce_list(cls, value: Any) -> Any:
        if value is None:
            return []
        if isinstance(value, str):
            return [item.strip() for item in value.split(",") if item.strip()]
        return value

    @field_validator("categories")
    @classmethod
    def _validate_categories(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            upper = item.strip().upper()
            if not re.match(r"^[A-Z][A-Z0-9_]{1,63}$", upper):
                raise ValueError(f"invalid alert category: {item}")
            cleaned.append(upper)
        return cleaned

    @field_validator("severities")
    @classmethod
    def _validate_severities(cls, value: list[str]) -> list[str]:
        cleaned: list[str] = []
        for item in value:
            lower = item.strip().lower()
            if lower not in SEVERITIES:
                raise ValueError(f"invalid severity: {item}")
            cleaned.append(lower)
        return cleaned

    def matches(self, category: str, severity: str) -> bool:
        """Return True when the trigger matches the given alert attributes."""
        if self.categories and category.upper() not in self.categories:
            return False
        if self.severities and severity.lower() not in self.severities:
            return False
        return True


class PlaybookDefinition(BaseModel):
    """Validated playbook specification."""

    model_config = ConfigDict(extra="forbid")

    id: str = Field(min_length=2, max_length=64)
    name: str = Field(min_length=1, max_length=120)
    description: str = Field(default="", max_length=500)
    enabled: bool = True
    priority: int = Field(default=0, ge=-1000, le=1000)
    auto_approve: bool = False
    trigger: PlaybookTrigger = Field(default_factory=PlaybookTrigger)
    actions: list[ActionSpec] = Field(min_length=1, max_length=10)

    @field_validator("id")
    @classmethod
    def _validate_id(cls, value: str) -> str:
        cleaned = value.strip()
        if not PLAYBOOK_ID_PATTERN.match(cleaned):
            raise ValueError("id must match ^[a-z][a-z0-9_-]{1,63}$")
        return cleaned


def _yaml_load(content: str) -> Any:
    try:
        return yaml.safe_load(content)
    except yaml.YAMLError as exc:
        raise ValueError(f"invalid YAML: {exc}") from exc


def parse_playbooks_document(content: str, fmt: str = "auto") -> list[PlaybookDefinition]:
    """Parse a YAML/JSON document containing one or more playbooks."""
    fmt_lower = (fmt or "auto").strip().lower()
    stripped = content.lstrip()
    if fmt_lower == "auto":
        fmt_lower = "json" if stripped.startswith(("{", "[")) else "yaml"
    if fmt_lower == "json":
        try:
            data = json.loads(content)
        except json.JSONDecodeError as exc:
            raise ValueError(f"invalid JSON: {exc}") from exc
    elif fmt_lower == "yaml":
        data = _yaml_load(content)
    else:
        raise ValueError(f"unsupported format: {fmt}")

    if data is None:
        raise ValueError("document is empty")
    if isinstance(data, dict) and "playbooks" in data:
        entries = data["playbooks"]
    elif isinstance(data, dict):
        entries = [data]
    elif isinstance(data, list):
        entries = data
    else:
        raise ValueError("document must contain a playbook or a 'playbooks' list")
    if not isinstance(entries, list) or not entries:
        raise ValueError("no playbooks found in document")
    seen: set[str] = set()
    definitions: list[PlaybookDefinition] = []
    for entry in entries:
        if not isinstance(entry, dict):
            raise ValueError("each playbook must be an object")
        definition = PlaybookDefinition.model_validate(entry)
        if definition.id in seen:
            raise ValueError(f"duplicate playbook id: {definition.id}")
        seen.add(definition.id)
        definitions.append(definition)
    return definitions


def dump_playbooks_document(definitions: Sequence[PlaybookDefinition], fmt: str = "yaml") -> str:
    """Serialise playbooks to YAML or pretty JSON."""
    payload = {"version": 1, "playbooks": [item.model_dump(mode="json") for item in definitions]}
    if fmt.lower() == "json":
        return json.dumps(payload, ensure_ascii=False, indent=2)
    return yaml.safe_dump(payload, allow_unicode=True, sort_keys=False)


def load_default_playbooks() -> list[PlaybookDefinition]:
    """Load the built-in default playbooks shipped with the manager."""
    return parse_playbooks_document(DEFAULT_PLAYBOOKS_PATH.read_text(encoding="utf-8"), "yaml")


__all__ = [
    "DEFAULT_PLAYBOOKS_PATH",
    "SEVERITIES",
    "ActionSpec",
    "PlaybookDefinition",
    "PlaybookTrigger",
    "dump_playbooks_document",
    "load_default_playbooks",
    "parse_playbooks_document",
]
