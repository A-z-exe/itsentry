"""Persistence and scanning helpers for YARA rules (Phase 5)."""

from __future__ import annotations

import base64
import binascii
from typing import Any

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.engines.yara_engine import (
    YaraRule,
    YaraSyntaxError,
    compile_yara_source,
    scan_bytes,
)
from app.models.advanced import YaraRule as YaraRuleRow
from app.schemas import YaraMatchOut, YaraRuleOut, YaraScanResponse

DEFAULT_YARA_RULES: tuple[dict[str, Any], ...] = (
    {
        "id": "powershell-encoded",
        "name": "Suspicious PowerShell",
        "description": "Detects common PowerShell execution and encoded command indicators",
        "severity": "high",
        "tags": ["powershell", "execution"],
        "source": (
            "rule Suspicious_PowerShell_Execution : powershell execution {\n"
            "  meta:\n"
            '    author = "Sentinel"\n'
            "    severity = 8\n"
            "  strings:\n"
            '    $a = "Invoke-Expression" nocase\n'
            '    $b = "-EncodedCommand" nocase\n'
            '    $c = "DownloadString" nocase\n'
            "  condition:\n"
            "    any of them\n"
            "}\n"
        ),
    },
    {
        "id": "mimikatz-credential-dump",
        "name": "Mimikatz Credential Dumping",
        "description": "Matches well-known Mimikatz credential access strings",
        "severity": "critical",
        "tags": ["credential-access", "mimikatz"],
        "source": (
            "rule Mimikatz_Credential_Dumping : credential_access {\n"
            "  meta:\n"
            '    author = "Sentinel"\n'
            "  strings:\n"
            '    $a = "sekurlsa::logonpasswords" nocase\n'
            '    $b = "mimikatz" nocase\n'
            "  condition:\n"
            "    any of them\n"
            "}\n"
        ),
    },
    {
        "id": "ransomware-note",
        "name": "Ransomware Note Indicator",
        "description": "Matches combined ransom-note phrases",
        "severity": "high",
        "tags": ["ransomware", "impact"],
        "source": (
            "rule Ransomware_Note : ransomware {\n"
            "  strings:\n"
            '    $a = "your files have been encrypted" nocase\n'
            '    $b = "bitcoin" nocase\n'
            "  condition:\n"
            "    all of them\n"
            "}\n"
        ),
    },
)


class YaraLimitError(ValueError):
    """Raised when scan input exceeds the configured byte limit."""


class YaraDecodeError(ValueError):
    """Raised when the supplied content cannot be decoded/compiled."""


def compile_source(source: str) -> list[YaraRule]:
    """Compile source text, mapping syntax failures to ``YaraDecodeError``."""
    try:
        return compile_yara_source(source)
    except YaraSyntaxError as exc:
        raise YaraDecodeError(str(exc)) from exc


def compiled_rule_names(source: str) -> list[str]:
    """Return the inner rule names declared in ``source`` (empty if invalid)."""
    try:
        return [rule.name for rule in compile_yara_source(source)]
    except YaraSyntaxError:
        return []


def rule_out(row: YaraRuleRow) -> YaraRuleOut:
    """Serialize a persisted YARA rule row."""
    return YaraRuleOut(
        id=row.id,
        name=row.name,
        description=row.description,
        source=row.source,
        enabled=row.enabled,
        severity=row.severity,
        tags=list(row.tags or []),
        is_builtin=row.is_builtin,
        rule_names=compiled_rule_names(row.source),
        created_at=row.created_at,
        updated_at=row.updated_at,
    )


def seed_default_yara_rules(db: Session) -> int:
    """Insert missing built-in YARA rules; return the number inserted."""
    inserted = 0
    for item in DEFAULT_YARA_RULES:
        if db.get(YaraRuleRow, item["id"]) is not None:
            continue
        row = YaraRuleRow(
            id=item["id"],
            name=item["name"],
            description=item["description"],
            source=item["source"],
            enabled=True,
            severity=item["severity"],
            tags=list(item["tags"]),
            is_builtin=True,
        )
        db.add(row)
        inserted += 1
    if inserted:
        db.commit()
    return inserted


def scan_content(
    db: Session,
    *,
    content: str,
    encoding: str,
    rule_ids: list[str] | None,
    settings: Settings,
) -> YaraScanResponse:
    """Decode content and scan it against enabled persisted rules."""
    if not settings.yara_enabled:
        raise YaraDecodeError("YARA scanning is disabled")
    if encoding == "base64":
        try:
            data = base64.b64decode(content.encode("ascii"), validate=True)
        except (binascii.Error, ValueError, UnicodeEncodeError) as exc:
            raise YaraDecodeError("Invalid base64 content") from exc
    else:
        data = content.encode("utf-8")
    if len(data) > settings.yara_max_scan_bytes:
        raise YaraLimitError(f"Scan content exceeds {settings.yara_max_scan_bytes} bytes")

    query = select(YaraRuleRow).where(YaraRuleRow.enabled.is_(True)).order_by(YaraRuleRow.id)
    if rule_ids:
        query = query.where(YaraRuleRow.id.in_(rule_ids))
    rows = list(db.scalars(query))
    if len(rows) > settings.yara_max_rules:
        rows = rows[: settings.yara_max_rules]

    matches: list[YaraMatchOut] = []
    evaluated = 0
    for row in rows:
        try:
            compiled = compile_yara_source(row.source)
        except YaraSyntaxError:
            continue
        evaluated += len(compiled)
        for result in scan_bytes(data, compiled):
            matches.append(
                YaraMatchOut(
                    rule_id=row.id,
                    rule=result.rule,
                    tags=sorted(set(row.tags or []) | set(result.tags)),
                    severity=row.severity,
                    meta=result.meta,
                    matched_strings=list(result.matched_strings),
                )
            )
    return YaraScanResponse(
        scanned_bytes=len(data),
        rules_evaluated=evaluated,
        matched=matches,
        matches_count=len(matches),
    )


__all__ = [
    "DEFAULT_YARA_RULES",
    "YaraDecodeError",
    "YaraLimitError",
    "compile_source",
    "compiled_rule_names",
    "rule_out",
    "scan_content",
    "seed_default_yara_rules",
]
