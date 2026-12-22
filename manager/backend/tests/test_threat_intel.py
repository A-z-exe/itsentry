"""Threat-intelligence service and API tests (Phase 5)."""

from __future__ import annotations

from datetime import timedelta

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import select

from app.core.config import Settings, get_settings
from app.core.utils import utcnow
from app.main import app
from app.models.advanced import ThreatIntelCache
from app.models.response import AuditLog
from app.services.threat_intel_service import (
    ThreatIntelService,
    aggregate_verdict,
    classify_indicator,
)
from tests.conftest import SessionLocal

THREAT_INTEL = "/api/v1/threat-intel"
LOOKUP = f"{THREAT_INTEL}/lookup"
CACHE = f"{THREAT_INTEL}/cache"
STATUS = f"{THREAT_INTEL}/status"


def _settings(**overrides: object) -> Settings:
    return get_settings().model_copy(update=overrides)


def _enabled_settings(**overrides: object) -> Settings:
    base: dict[str, object] = {
        "threat_intel_enabled": True,
        "abuseipdb_api_key": "abuse-key",
        "virustotal_api_key": "vt-key",
    }
    base.update(overrides)
    return _settings(**base)


def _client_factory(handler):
    def factory() -> httpx.Client:
        return httpx.Client(transport=httpx.MockTransport(handler), timeout=5.0)

    return factory


def _handler(
    *,
    abuse_score: float = 92,
    vt_malicious: int = 10,
    vt_suspicious: int = 2,
    abuse_fail: bool = False,
    vt_fail: bool = False,
    calls: dict[str, int] | None = None,
    bad_json: bool = False,
):
    def handler(request: httpx.Request) -> httpx.Response:
        url = str(request.url)
        if calls is not None:
            if "abuseipdb" in url:
                calls["abuseipdb"] = calls.get("abuseipdb", 0) + 1
            elif "virustotal" in url:
                calls["virustotal"] = calls.get("virustotal", 0) + 1
        if bad_json:
            return httpx.Response(200, text="not-json", request=request)
        if "abuseipdb" in url:
            assert request.headers["Key"] == "abuse-key"
            assert request.url.params["ipAddress"]
            if abuse_fail:
                return httpx.Response(503, json={"errors": []}, request=request)
            return httpx.Response(
                200,
                json={
                    "data": {
                        "abuseConfidenceScore": abuse_score,
                        "totalReports": 15,
                        "countryCode": "RU",
                        "isWhitelisted": False,
                        "usageType": "Data Center",
                    }
                },
                request=request,
            )
        assert request.headers["x-apikey"] == "vt-key"
        if vt_fail:
            raise httpx.ConnectError("connection refused", request=request)
        total_harmless = 50
        total_undetected = 38
        return httpx.Response(
            200,
            json={
                "data": {
                    "attributes": {
                        "last_analysis_stats": {
                            "malicious": vt_malicious,
                            "suspicious": vt_suspicious,
                            "harmless": total_harmless,
                            "undetected": total_undetected,
                        },
                        "reputation": -40,
                    }
                }
            },
            request=request,
        )

    return handler


def test_classify_indicator_handles_all_types():
    assert classify_indicator(" 8.8.8.8 ") == ("8.8.8.8", "ip")
    assert classify_indicator("2001:4860:4860::8888") == ("2001:4860:4860::8888", "ip")
    assert classify_indicator("Evil.Example.COM.") == ("evil.example.com", "domain")
    assert classify_indicator("HTTPS://Evil.example/Path") == ("https://evil.example/path", "url")
    digest = "a" * 64
    assert classify_indicator(digest.upper()) == (digest, "hash")
    assert classify_indicator("d41d8cd98f00b204e9800998ecf8427e")[1] == "hash"
    assert classify_indicator("not a valid indicator !!!") == (
        "not a valid indicator !!!",
        "unknown",
    )
    assert classify_indicator("   ") == ("", "unknown")


def test_aggregate_verdict_combines_provider_results():
    from app.schemas import ThreatIntelSourceResult

    def result(source: str, status: str, verdict: str, score: float):
        return ThreatIntelSourceResult(
            source=source, status=status, verdict=verdict, score=score  # type: ignore[arg-type]
        )

    assert aggregate_verdict([]) == ("unknown", 0.0)
    assert aggregate_verdict([result("abuseipdb", "disabled", "unknown", 0.0)]) == ("unknown", 0.0)
    verdict, score = aggregate_verdict(
        [
            result("abuseipdb", "ok", "clean", 0.0),
            result("virustotal", "ok", "malicious", 80.0),
        ]
    )
    assert (verdict, score) == ("malicious", 80.0)
    verdict, score = aggregate_verdict(
        [
            result("abuseipdb", "ok", "clean", 5.0),
            result("virustotal", "ok", "suspicious", 12.5),
        ]
    )
    assert (verdict, score) == ("suspicious", 12.5)
    verdict, score = aggregate_verdict(
        [
            result("abuseipdb", "ok", "clean", 5.0),
            result("virustotal", "ok", "clean", 1.5),
        ]
    )
    assert (verdict, score) == ("clean", 5.0)
    verdict, score = aggregate_verdict(
        [
            result("abuseipdb", "ok", "unknown", 1.0),
            result("virustotal", "error", "malicious", 99.0),
        ]
    )
    assert (verdict, score) == ("unknown", 1.0)


def test_lookup_disabled_when_no_keys():
    cfg = _settings(threat_intel_enabled=False, abuseipdb_api_key="", virustotal_api_key="")
    service = ThreatIntelService(cfg)
    with SessionLocal() as db:
        result = service.lookup(db, "8.8.8.8")
        assert result.configured is False
        assert result.verdict == "unknown"
        assert result.indicator_type == "ip"
        assert len(result.results) == 2
        assert all(item.status == "disabled" for item in result.results)
        assert result.summary == "No external provider was queried for 8.8.8.8."
        assert service.status(db)["available"] is False


def test_lookup_enabled_without_keys_reports_disabled():
    cfg = _settings(threat_intel_enabled=True, abuseipdb_api_key="", virustotal_api_key="")
    service = ThreatIntelService(cfg)
    with SessionLocal() as db:
        result = service.lookup(db, "8.8.8.8")
        assert result.configured is False
        assert {item.status for item in result.results} == {"disabled"}


def test_lookup_success_and_cache_behavior():
    calls: dict[str, int] = {}
    service = ThreatIntelService(
        _enabled_settings(),
        client_factory=_client_factory(_handler(calls=calls)),
    )
    with SessionLocal() as db:
        first = service.lookup(db, "8.8.8.8")
        assert first.configured is True
        assert first.verdict == "malicious"
        assert first.score == 92.0
        assert "flagged as malicious" in first.summary
        assert calls == {"abuseipdb": 1, "virustotal": 1}
        by_source = {item.source: item for item in first.results}
        assert by_source["abuseipdb"].status == "ok"
        assert by_source["abuseipdb"].cached is False
        assert by_source["abuseipdb"].verdict == "malicious"
        assert by_source["abuseipdb"].score == 92.0
        assert by_source["abuseipdb"].total == 15
        assert by_source["virustotal"].score == 11.0
        assert by_source["virustotal"].malicious == 10
        assert by_source["virustotal"].total == 100
        assert "detections=10/100" in by_source["virustotal"].detail

        second = service.lookup(db, "8.8.8.8")
        assert calls == {"abuseipdb": 1, "virustotal": 1}
        assert second.score == 92.0
        assert all(item.cached for item in second.results)
        assert all(item.detail == "Cached result" for item in second.results)

        forced = service.lookup(db, "8.8.8.8", force=True)
        assert calls == {"abuseipdb": 2, "virustotal": 2}
        assert all(not item.cached for item in forced.results)
        assert service.status(db)["cache_entries"] == 2

        # Expire both cache rows and verify the next lookup refreshes them.
        for row in db.scalars(select(ThreatIntelCache)):
            row.checked_at = utcnow() - timedelta(seconds=7200)
        db.commit()
        refreshed = service.lookup(db, "8.8.8.8")
        assert calls == {"abuseipdb": 3, "virustotal": 3}
        assert refreshed.verdict == "malicious"

        assert service.clear_cache(db) == 2
        assert service.clear_cache(db) == 0
        assert service.status(db)["cache_entries"] == 0


def test_lookup_source_filter_and_not_applicable_sources():
    calls: dict[str, int] = {}
    service = ThreatIntelService(
        _enabled_settings(),
        client_factory=_client_factory(_handler(calls=calls)),
    )
    with SessionLocal() as db:
        only_vt = service.lookup(db, "evil.example.com", sources=["virustotal"])
        assert [item.source for item in only_vt.results] == ["virustotal"]
        assert calls == {"virustotal": 1}
        assert only_vt.indicator_type == "domain"
        assert only_vt.results[0].verdict == "malicious"

        known_hash = "b" * 64
        hash_result = service.lookup(db, known_hash, sources=["abuseipdb", "virustotal"])
        by_source = {item.source: item for item in hash_result.results}
        assert by_source["abuseipdb"].status == "not_applicable"
        assert by_source["virustotal"].status == "ok"
        assert hash_result.indicator_type == "hash"

        url_result = service.lookup(db, "https://evil.example/payload", sources=["virustotal"])
        assert url_result.indicator_type == "url"
        assert url_result.results[0].status == "ok"

        unknown = service.lookup(db, "???", sources=["abuseipdb", "virustotal"])
        assert unknown.indicator_type == "unknown"
        assert unknown.verdict == "unknown"
        assert {item.status for item in unknown.results} == {"not_applicable"}
        assert unknown.summary.startswith("No external provider was queried")

        # Unknown provider names are ignored and fall back to all providers.
        fallback = service.lookup(db, "1.1.1.1", sources=["bogus"])
        assert {item.source for item in fallback.results} == {"abuseipdb", "virustotal"}

        empty = service.lookup(db, "   ")
        assert empty.indicator == ""
        assert all(item.status == "error" for item in empty.results)
        assert "Empty indicator" in empty.results[0].detail


def test_lookup_clean_verdict_from_virustotal():
    service = ThreatIntelService(
        _enabled_settings(abuseipdb_api_key=""),
        client_factory=_client_factory(_handler(vt_malicious=0, vt_suspicious=0)),
    )
    with SessionLocal() as db:
        result = service.lookup(db, "example.com")
        assert result.verdict == "clean"
        assert result.score == 0.0
        assert result.summary == "No malicious reports were found for example.com."
        by_source = {item.source: item for item in result.results}
        assert by_source["abuseipdb"].status == "disabled"
        assert by_source["virustotal"].status == "ok"


def test_lookup_suspicious_verdict_from_score():
    handler = _handler(abuse_score=40, vt_malicious=0, vt_suspicious=0)
    service = ThreatIntelService(
        _enabled_settings(virustotal_api_key=""), client_factory=_client_factory(handler)
    )
    with SessionLocal() as db:
        result = service.lookup(db, "10.0.0.9")
        assert result.verdict == "suspicious"
        assert result.score == 40.0
        assert "looks suspicious" in result.summary


def test_lookup_provider_errors_are_reported_per_source():
    calls: dict[str, int] = {}
    service = ThreatIntelService(
        _enabled_settings(),
        client_factory=_client_factory(_handler(abuse_fail=True, vt_fail=True, calls=calls)),
    )
    with SessionLocal() as db:
        result = service.lookup(db, "8.8.8.8")
        assert result.verdict == "unknown"
        assert result.score == 0.0
        by_source = {item.source: item for item in result.results}
        assert by_source["abuseipdb"].status == "error"
        assert "HTTPStatusError" in by_source["abuseipdb"].detail
        assert by_source["virustotal"].status == "error"
        assert "ConnectError" in by_source["virustotal"].detail
        assert "no verdict" in result.summary
        assert service.status(db)["cache_entries"] == 0


def test_lookup_invalid_json_is_caught():
    service = ThreatIntelService(
        _enabled_settings(virustotal_api_key=""),
        client_factory=_client_factory(_handler(bad_json=True)),
    )
    with SessionLocal() as db:
        result = service.lookup(db, "8.8.4.4")
        assert result.results[0].status == "error"
        assert "JSONDecodeError" in result.results[0].detail


def test_lookup_unconfigured_single_source_is_disabled():
    service = ThreatIntelService(
        _enabled_settings(abuseipdb_api_key=""),
        client_factory=_client_factory(_handler()),
    )
    with SessionLocal() as db:
        result = service.lookup(db, "8.8.8.8")
        by_source = {item.source: item for item in result.results}
        assert by_source["abuseipdb"].status == "disabled"
        assert by_source["virustotal"].status == "ok"


def test_threat_intel_api_status_lookup_cache_and_clear(
    client: TestClient, admin_headers: dict[str, str], analyst_headers: dict[str, str]
):
    calls: dict[str, int] = {}
    service = ThreatIntelService(
        _enabled_settings(),
        client_factory=_client_factory(_handler(calls=calls)),
    )
    app.state.threat_intel = service

    status_resp = client.get(STATUS, headers=analyst_headers)
    assert status_resp.status_code == 200, status_resp.text
    assert status_resp.json() == {
        "enabled": True,
        "configured_sources": ["abuseipdb", "virustotal"],
        "available": True,
        "cache_ttl_sec": 3600,
        "cache_entries": 0,
    }

    lookup = client.post(LOOKUP, json={"indicator": "8.8.8.8"}, headers=analyst_headers)
    assert lookup.status_code == 200, lookup.text
    body = lookup.json()
    assert body["indicator"] == "8.8.8.8"
    assert body["indicator_type"] == "ip"
    assert body["configured"] is True
    assert body["verdict"] == "malicious"
    assert body["score"] == 92.0
    assert len(body["results"]) == 2
    assert body["checked_at"]

    again = client.post(LOOKUP, json={"indicator": "8.8.8.8"}, headers=analyst_headers)
    assert again.status_code == 200
    assert all(item["cached"] for item in again.json()["results"])
    assert calls == {"abuseipdb": 1, "virustotal": 1}

    filtered = client.post(
        LOOKUP,
        json={"indicator": "example.org", "sources": ["virustotal"]},
        headers=analyst_headers,
    )
    assert filtered.status_code == 200, filtered.text
    assert [item["source"] for item in filtered.json()["results"]] == ["virustotal"]

    cache_list = client.get(CACHE, headers=analyst_headers)
    assert cache_list.status_code == 200
    listed = cache_list.json()
    assert listed["total"] == 3
    assert {item["source"] for item in listed["items"]} == {"abuseipdb", "virustotal"}
    assert any(item["indicator"] == "8.8.8.8" for item in listed["items"])
    assert (
        client.get(CACHE, params={"limit": 1, "offset": 1}, headers=analyst_headers).json()["total"]
        == 3
    )

    assert client.delete(CACHE, headers=analyst_headers).status_code == 403
    cleared = client.delete(CACHE, headers=admin_headers)
    assert cleared.status_code == 200
    assert cleared.json() == {"deleted": 3}
    assert client.get(CACHE, headers=analyst_headers).json()["total"] == 0

    with SessionLocal() as db:
        audit = list(
            db.scalars(select(AuditLog).where(AuditLog.action == "threat_intel.cache_clear"))
        )
    assert len(audit) == 1
    assert audit[0].detail == {"deleted": 3}
    assert audit[0].actor == "admin"


def test_threat_intel_api_validation_and_defaults(
    client: TestClient, admin_headers: dict[str, str]
):
    # Default test settings disable threat intelligence and have no API keys.
    status_body = client.get(STATUS, headers=admin_headers).json()
    assert status_body["enabled"] is False
    assert status_body["configured_sources"] == []
    assert status_body["available"] is False

    lookup = client.post(LOOKUP, json={"indicator": "8.8.8.8"}, headers=admin_headers)
    assert lookup.status_code == 200
    assert lookup.json()["verdict"] == "unknown"
    assert all(item["status"] == "disabled" for item in lookup.json()["results"])

    assert (
        client.post(
            LOOKUP, json={"indicator": "1.1.1.1", "sources": ["nope"]}, headers=admin_headers
        ).status_code
        == 422
    )
    assert (
        client.post(LOOKUP, json={"indicator": "", "extra": 1}, headers=admin_headers).status_code
        == 422
    )
    assert client.get(STATUS).status_code == 401
    assert client.post(LOOKUP, json={"indicator": "8.8.8.8"}).status_code == 401
    assert client.delete(CACHE).status_code == 401


@pytest.mark.parametrize(
    ("base_url", "expected_path"),
    [
        ("https://api.abuseipdb.com/api/v2/", "/api/v2/check"),
    ],
)
def test_custom_base_url_trailing_slash_is_normalized(base_url: str, expected_path: str):
    seen: list[str] = []

    def handler(request: httpx.Request) -> httpx.Response:
        seen.append(request.url.path)
        return httpx.Response(
            200,
            json={"data": {"abuseConfidenceScore": 0, "totalReports": 0}},
            request=request,
        )

    cfg = _enabled_settings(
        virustotal_api_key="",
        threat_intel_base_url_abuseipdb=base_url,
    )
    service = ThreatIntelService(cfg, client_factory=_client_factory(handler))
    with SessionLocal() as db:
        result = service.lookup(db, "8.8.8.8", sources=["abuseipdb"])
        assert result.verdict == "clean"
        assert seen == [expected_path]
        assert "No malicious reports" in result.summary
