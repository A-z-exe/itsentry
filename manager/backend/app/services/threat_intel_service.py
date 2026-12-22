"""Threat-intelligence enrichment against AbuseIPDB and VirusTotal (Phase 5).

The service is deliberately injectable: ``client_factory`` allows tests to
supply an ``httpx.Client`` backed by ``httpx.MockTransport`` and no real
network call is ever made when no API key is configured.
"""

from __future__ import annotations

import base64
import ipaddress
import logging
import re
from collections.abc import Callable
from datetime import timedelta
from typing import Any

import httpx
from sqlalchemy import delete, func, select
from sqlalchemy.orm import Session

from app.core.config import Settings
from app.core.utils import normalize_utc, utcnow
from app.models.advanced import ThreatIntelCache
from app.schemas import (
    ThreatIntelLookupResponse,
    ThreatIntelSourceResult,
)

logger = logging.getLogger(__name__)

_DOMAIN_RE = re.compile(r"^(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
_HASH_RE = re.compile(r"^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$")
_ALLOWED_SOURCES = ("abuseipdb", "virustotal")


def classify_indicator(raw: str) -> tuple[str, str]:
    """Normalise an indicator and classify it as ip/domain/hash/url/unknown."""
    value = raw.strip()
    if not value:
        return "", "unknown"
    try:
        return str(ipaddress.ip_address(value)), "ip"
    except ValueError:
        pass
    lowered = value.lower()
    if lowered.startswith(("http://", "https://")):
        return lowered, "url"
    domain_candidate = lowered.rstrip(".")
    if _DOMAIN_RE.match(domain_candidate):
        return domain_candidate, "domain"
    if _HASH_RE.match(lowered):
        return lowered, "hash"
    return lowered, "unknown"


def _verdict_from_score(score: float) -> str:
    if score >= 75:
        return "malicious"
    if score >= 25:
        return "suspicious"
    return "clean"


def aggregate_verdict(results: list[ThreatIntelSourceResult]) -> tuple[str, float]:
    """Combine provider verdicts, preferring the most severe outcome."""
    active = [r for r in results if r.status == "ok"]
    if not active:
        return "unknown", 0.0
    score = max(r.score for r in active)
    verdicts = {r.verdict for r in active}
    if "malicious" in verdicts:
        verdict = "malicious"
    elif "suspicious" in verdicts:
        verdict = "suspicious"
    elif "clean" in verdicts:
        verdict = "clean"
    else:
        verdict = "unknown"
    return verdict, round(score, 2)


def _summary(indicator: str, verdict: str, score: float, has_result: bool) -> str:
    if not has_result:
        return f"No external provider was queried for {indicator}."
    if verdict == "malicious":
        return f"{indicator} is flagged as malicious (risk score {score:.0f}/100)."
    if verdict == "suspicious":
        return f"{indicator} looks suspicious (risk score {score:.0f}/100)."
    if verdict == "clean":
        return f"No malicious reports were found for {indicator}."
    return f"Threat-intelligence providers returned no verdict for {indicator}."


class ThreatIntelService:
    """Cached AbuseIPDB / VirusTotal lookups."""

    def __init__(
        self,
        settings: Settings,
        client_factory: Callable[[], httpx.Client] | None = None,
    ) -> None:
        self.settings = settings
        self._client_factory = client_factory or self._default_client

    def _default_client(self) -> httpx.Client:
        return httpx.Client(timeout=self.settings.threat_intel_timeout_sec)

    @property
    def configured_sources(self) -> list[str]:
        return self.settings.configured_threat_intel_sources

    def _source_configured(self, source: str) -> bool:
        if not self.settings.threat_intel_enabled:
            return False
        if source == "abuseipdb":
            return bool(self.settings.abuseipdb_api_key)
        if source == "virustotal":
            return bool(self.settings.virustotal_api_key)
        return False

    @staticmethod
    def _cache_row(
        db: Session, indicator: str, source: str, ttl_sec: int
    ) -> ThreatIntelCache | None:
        row = db.get(ThreatIntelCache, (indicator, source))
        if row is None:
            return None
        checked = normalize_utc(row.checked_at) or row.checked_at
        if utcnow() - checked > timedelta(seconds=ttl_sec):
            return None
        return row

    @staticmethod
    def _store_cache(
        db: Session,
        *,
        indicator: str,
        indicator_type: str,
        result: ThreatIntelSourceResult,
        raw: dict[str, Any],
    ) -> None:
        row = ThreatIntelCache(
            indicator=indicator,
            source=result.source,
            indicator_type=indicator_type,
            verdict=result.verdict,
            score=result.score,
            malicious_count=result.malicious,
            total_count=result.total,
            raw=raw,
            checked_at=utcnow(),
        )
        db.merge(row)

    def _query_abuseipdb(
        self, client: httpx.Client, indicator: str
    ) -> tuple[ThreatIntelSourceResult, dict[str, Any]]:
        response = client.get(
            f"{self.settings.threat_intel_base_url_abuseipdb.rstrip('/')}/check",
            params={"ipAddress": indicator, "maxAgeInDays": 90},
            headers={"Key": self.settings.abuseipdb_api_key, "Accept": "application/json"},
        )
        response.raise_for_status()
        payload = response.json()
        data = payload.get("data") or {}
        score = float(data.get("abuseConfidenceScore") or 0)
        total = int(data.get("totalReports") or 0)
        country = data.get("countryCode") or "-"
        detail = f"AbuseIPDB reports={total}, country={country}"
        raw = {
            "abuseConfidenceScore": score,
            "totalReports": total,
            "countryCode": data.get("countryCode"),
            "isWhitelisted": data.get("isWhitelisted"),
            "usageType": data.get("usageType"),
        }
        result = ThreatIntelSourceResult(
            source="abuseipdb",
            status="ok",
            verdict=_verdict_from_score(score),  # type: ignore[arg-type]
            score=round(score, 2),
            malicious=total,
            total=total,
            detail=detail,
        )
        return result, raw

    def _query_virustotal(
        self, client: httpx.Client, indicator: str, indicator_type: str
    ) -> tuple[ThreatIntelSourceResult, dict[str, Any]]:
        if indicator_type == "ip":
            path = f"ip_addresses/{indicator}"
        elif indicator_type == "domain":
            path = f"domains/{indicator}"
        elif indicator_type == "hash":
            path = f"files/{indicator}"
        elif indicator_type == "url":
            encoded = base64.urlsafe_b64encode(indicator.encode()).decode().rstrip("=")
            path = f"urls/{encoded}"
        else:
            return (
                ThreatIntelSourceResult(
                    source="virustotal",
                    status="not_applicable",
                    detail="Unsupported indicator type for VirusTotal",
                ),
                {},
            )
        response = client.get(
            f"{self.settings.threat_intel_base_url_virustotal.rstrip('/')}/{path}",
            headers={"x-apikey": self.settings.virustotal_api_key, "Accept": "application/json"},
        )
        response.raise_for_status()
        payload = response.json()
        attributes = (payload.get("data") or {}).get("attributes") or {}
        stats = attributes.get("last_analysis_stats") or {}
        malicious = int(stats.get("malicious") or 0)
        suspicious = int(stats.get("suspicious") or 0)
        harmless = int(stats.get("harmless") or 0)
        undetected = int(stats.get("undetected") or 0)
        total = malicious + suspicious + harmless + undetected
        score = round(((malicious + suspicious * 0.5) / total) * 100, 2) if total else 0.0
        if malicious > 0:
            verdict = "malicious"
        elif suspicious > 0:
            verdict = "suspicious"
        else:
            verdict = "clean"
        raw = {
            "last_analysis_stats": {
                "malicious": malicious,
                "suspicious": suspicious,
                "harmless": harmless,
                "undetected": undetected,
            },
            "reputation": attributes.get("reputation"),
        }
        result = ThreatIntelSourceResult(
            source="virustotal",
            status="ok",
            verdict=verdict,  # type: ignore[arg-type]
            score=score,
            malicious=malicious,
            total=total,
            detail=f"VirusTotal detections={malicious}/{total}",
        )
        return result, raw

    def _query_source(
        self,
        client: httpx.Client,
        source: str,
        indicator: str,
        indicator_type: str,
    ) -> tuple[ThreatIntelSourceResult, dict[str, Any]]:
        if source == "abuseipdb":
            if indicator_type != "ip":
                return (
                    ThreatIntelSourceResult(
                        source="abuseipdb",
                        status="not_applicable",
                        detail="AbuseIPDB only supports IPv4/IPv6 addresses",
                    ),
                    {},
                )
            return self._query_abuseipdb(client, indicator)
        if source == "virustotal":
            return self._query_virustotal(client, indicator, indicator_type)
        return (
            ThreatIntelSourceResult(source=source, status="disabled", detail="Unknown provider"),
            {},
        )

    def lookup(
        self,
        db: Session,
        indicator: str,
        *,
        sources: list[str] | None = None,
        force: bool = False,
    ) -> ThreatIntelLookupResponse:
        """Look up one indicator, using the DB cache unless ``force`` is set."""
        normalized, indicator_type = classify_indicator(indicator)
        requested = [s for s in (sources or _ALLOWED_SOURCES) if s in _ALLOWED_SOURCES]
        if not requested:
            requested = list(_ALLOWED_SOURCES)
        results: list[ThreatIntelSourceResult] = []
        dirty = False
        client: httpx.Client | None = None
        try:
            for source in requested:
                if not self._source_configured(source):
                    results.append(
                        ThreatIntelSourceResult(
                            source=source,
                            status="disabled",
                            detail="Provider disabled or API key not configured",
                        )
                    )
                    continue
                if normalized and not force:
                    cached = self._cache_row(
                        db, normalized, source, self.settings.threat_intel_cache_ttl_sec
                    )
                    if cached is not None:
                        results.append(
                            ThreatIntelSourceResult(
                                source=source,
                                status="ok",
                                verdict=cached.verdict,  # type: ignore[arg-type]
                                score=float(cached.score),
                                malicious=int(cached.malicious_count),
                                total=int(cached.total_count),
                                detail="Cached result",
                                cached=True,
                            )
                        )
                        continue
                if not normalized:
                    results.append(
                        ThreatIntelSourceResult(
                            source=source,
                            status="error",
                            detail="Empty indicator",
                        )
                    )
                    continue
                try:
                    if client is None:
                        client = self._client_factory()
                    result, raw = self._query_source(client, source, normalized, indicator_type)
                    if result.status == "ok":
                        self._store_cache(
                            db,
                            indicator=normalized,
                            indicator_type=indicator_type,
                            result=result,
                            raw=raw,
                        )
                        dirty = True
                except (httpx.HTTPError, ValueError, KeyError, TypeError) as exc:
                    logger.warning(
                        "Threat-intel lookup failed",
                        extra={
                            "extra_fields": {
                                "source": source,
                                "indicator": normalized,
                                "error": type(exc).__name__,
                            }
                        },
                    )
                    results.append(
                        ThreatIntelSourceResult(
                            source=source,
                            status="error",
                            detail=f"Provider request failed: {type(exc).__name__}",
                        )
                    )
                else:
                    results.append(result)
        finally:
            if client is not None:
                client.close()
            if dirty:
                db.commit()

        verdict, score = aggregate_verdict(results)
        has_result = any(r.status not in {"disabled", "not_applicable"} for r in results)
        return ThreatIntelLookupResponse(
            indicator=normalized or indicator.strip(),
            indicator_type=indicator_type,  # type: ignore[arg-type]
            configured=bool(self.configured_sources),
            verdict=verdict,  # type: ignore[arg-type]
            score=score,
            summary=_summary(normalized or indicator.strip(), verdict, score, has_result),
            results=results,
            checked_at=utcnow(),
        )

    def status(self, db: Session) -> dict[str, Any]:
        """Return configuration and cache statistics."""
        count = int(db.scalar(select(func.count()).select_from(ThreatIntelCache)) or 0)
        configured = self.configured_sources
        return {
            "enabled": self.settings.threat_intel_enabled,
            "configured_sources": configured,
            "available": bool(configured),
            "cache_ttl_sec": self.settings.threat_intel_cache_ttl_sec,
            "cache_entries": count,
        }

    def clear_cache(self, db: Session) -> int:
        """Delete every cached threat-intel verdict and return the row count."""
        count = int(db.scalar(select(func.count()).select_from(ThreatIntelCache)) or 0)
        db.execute(delete(ThreatIntelCache))
        db.commit()
        return count


__all__ = [
    "ThreatIntelService",
    "aggregate_verdict",
    "classify_indicator",
]
