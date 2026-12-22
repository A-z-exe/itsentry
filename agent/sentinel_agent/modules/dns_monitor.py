"""DNS monitoring: flag blocklisted, tunnelling and bursty domain lookups.

Queries come from a dnsmasq-style log file (``dns_log_path``) or, on Windows,
the local resolver cache (``ipconfig /displaydns``). The :class:`DnsAnomalyDetector`
applies lightweight heuristics (blocklist suffix, over-long domains, high
character entropy typical of DNS tunnelling, suspicious TLDs and query bursts)
and emits ``dns.anomaly`` events. Tests inject a ``provider`` returning domains.
"""

from __future__ import annotations

import logging
import math
import platform
import re
import subprocess
import threading
import time
from collections import deque
from collections.abc import Callable, Iterable
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

DEFAULT_SUSPICIOUS_TLDS: list[str] = [
    "xyz",
    "top",
    "tk",
    "pw",
    "cc",
    "ru",
    "su",
    "onion",
    "click",
    "country",
]
MIN_ENTROPY_LABEL_LEN = 16
MAX_LOG_BYTES = 131_072

DOMAIN_RE = re.compile(
    r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$"
)
_DISPLAYDNS_RE = re.compile(r"(?:Record Name|Name)[\s.:]*:\s*([A-Za-z0-9_.\-]+)", re.IGNORECASE)
_DNS_LOG_RE = re.compile(
    r"(?:query\[[A-Za-z0-9]+\]|qname[=:]|query[=:])\s*([A-Za-z0-9_.\-]+)", re.IGNORECASE
)
_GENERIC_DOMAIN_RE = re.compile(
    r"\b([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9-]{2,})+)\b"
)


def normalize_domain(value: Any) -> str | None:
    """Lower-case and validate a domain name; return ``None`` when invalid."""
    text = str(value or "").strip().lower().rstrip(".")
    if not text or len(text) > 253 or not DOMAIN_RE.match(text):
        return None
    return text


def domain_entropy(domain: str) -> float:
    """Shannon entropy (bits per character) over the domain's non-dot chars."""
    text = "".join(ch for ch in str(domain) if ch != ".")
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return round(-sum((n / length) * math.log2(n / length) for n in counts.values()), 3)


def _unique_domains(candidates: Iterable[str]) -> list[str]:
    seen: set[str] = set()
    ordered: list[str] = []
    for candidate in candidates:
        domain = normalize_domain(candidate)
        if domain and domain not in seen:
            seen.add(domain)
            ordered.append(domain)
    return ordered


def parse_displaydns(text: str) -> list[str]:
    """Extract domains from Windows ``ipconfig /displaydns`` output."""
    return _unique_domains(match.group(1) for match in _DISPLAYDNS_RE.finditer(text or ""))


def parse_dns_log(text: str) -> list[str]:
    """Extract queried domains from dnsmasq / resolver log lines."""
    candidates: list[str] = []
    for line in (text or "").splitlines():
        match = _DNS_LOG_RE.search(line)
        if match:
            candidates.append(match.group(1).rstrip("."))
            continue
        if "query" in line.lower() or "dns" in line.lower():
            candidates.extend(m.group(1) for m in _GENERIC_DOMAIN_RE.finditer(line))
    return _unique_domains(candidates)


def collect_recent_queries(config: Any) -> list[str]:
    """Best-effort recent DNS queries from the configured source."""
    log_path = getattr(config, "dns_log_path", None)
    if log_path:
        try:
            with Path(str(log_path)).open("rb") as handle:
                handle.seek(0, 2)
                size = handle.tell()
                handle.seek(max(0, size - MAX_LOG_BYTES))
                text = handle.read().decode("utf-8", errors="ignore")
        except OSError:
            logger.debug("DNS log file is not readable")
            return []
        return parse_dns_log(text)
    if platform.system().lower() != "windows":
        return []
    try:
        completed = subprocess.run(
            ["ipconfig", "/displaydns"],
            capture_output=True,
            text=True,
            timeout=5,
            check=False,
        )
    except (OSError, subprocess.SubprocessError):
        logger.debug("Could not read the Windows DNS resolver cache")
        return []
    if completed.returncode != 0:
        return []
    return parse_displaydns(completed.stdout)


class DnsAnomalyDetector:
    """Score DNS queries with simple heuristics and a per-domain cooldown."""

    def __init__(
        self,
        blocklist: Iterable[str] = (),
        *,
        max_domain_length: int = 50,
        query_threshold: int = 20,
        window_sec: float = 10.0,
        entropy_threshold: float = 3.6,
        cooldown_sec: float = 300.0,
        suspicious_tlds: Iterable[str] = DEFAULT_SUSPICIOUS_TLDS,
    ) -> None:
        self.blocklist = {
            item.strip().lower().lstrip("*.").rstrip(".") for item in blocklist if item.strip()
        }
        self.max_domain_length = max(10, int(max_domain_length))
        self.query_threshold = max(2, int(query_threshold))
        self.window_sec = max(0.1, float(window_sec))
        self.entropy_threshold = float(entropy_threshold)
        self.cooldown_sec = max(0.0, float(cooldown_sec))
        self.suspicious_tlds = {
            str(item).strip().lower().lstrip(".") for item in suspicious_tlds if item.strip()
        }
        self._queries: dict[str, deque[float]] = {}
        self._last_emitted: dict[str, float] = {}
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._queries.clear()
            self._last_emitted.clear()

    def _blocklisted(self, domain: str) -> bool:
        for entry in self.blocklist:
            if domain == entry or domain.endswith("." + entry):
                return True
        return False

    def observe(self, value: str, ts: float | None = None) -> dict[str, Any] | None:
        """Record one query and return an anomaly payload when warranted."""
        domain = normalize_domain(value)
        if domain is None:
            return None
        now = time.monotonic() if ts is None else float(ts)
        with self._lock:
            bucket = self._queries.setdefault(domain, deque())
            bucket.append(now)
            cutoff = now - self.window_sec
            while bucket and bucket[0] < cutoff:
                bucket.popleft()
            count = len(bucket)
            last = self._last_emitted.get(domain)
            if last is not None and now - last < self.cooldown_sec:
                return None
            reasons: list[str] = []
            if self._blocklisted(domain):
                reasons.append("blocklisted")
            if len(domain) > self.max_domain_length:
                reasons.append("long_domain")
            if domain.split(".")[0] in self.suspicious_tlds or (
                domain.rsplit(".", 1)[-1] in self.suspicious_tlds
            ):
                reasons.append("suspicious_tld")
            entropy = domain_entropy(domain)
            labels = domain.split(".")
            if (
                len(labels[0]) >= MIN_ENTROPY_LABEL_LEN
                and entropy >= self.entropy_threshold
                and not self._blocklisted(domain)
            ):
                reasons.append("high_entropy")
            if count >= self.query_threshold:
                reasons.append("query_burst")
            if not reasons:
                return None
            self._last_emitted[domain] = now
            return {
                "domain": domain,
                "reason": reasons[0],
                "reasons": reasons,
                "query_count": count,
                "window_sec": self.window_sec,
                "length": len(domain),
                "entropy": entropy,
            }


def run(
    config: Any,
    emit: Callable[[str, dict[str, Any]], None],
    stop_event: threading.Event,
    *,
    provider: Callable[[], Iterable[str]] | None = None,
    detector: DnsAnomalyDetector | None = None,
) -> None:
    """Poll DNS queries and emit ``dns.anomaly`` events for suspicious domains."""
    if not getattr(config, "dns_monitor_enabled", False):
        stop_event.wait()
        return
    collect = provider or (lambda: collect_recent_queries(config))
    tracker = detector or DnsAnomalyDetector(
        getattr(config, "dns_blocklist", []) or [],
        max_domain_length=getattr(config, "dns_max_domain_length", 50),
        query_threshold=getattr(config, "dns_query_threshold", 20),
        window_sec=getattr(config, "dns_window_sec", 10.0),
        entropy_threshold=getattr(config, "dns_entropy_threshold", 3.6),
        cooldown_sec=getattr(config, "dns_anomaly_cooldown_sec", 300.0),
        suspicious_tlds=getattr(config, "dns_suspicious_tlds", DEFAULT_SUSPICIOUS_TLDS),
    )
    interval = float(getattr(config, "dns_interval_sec", 5.0))
    while not stop_event.wait(interval):
        try:
            queries = list(collect())
        except Exception:
            logger.exception("DNS query collection failed")
            continue
        for query in queries:
            payload = tracker.observe(str(query))
            if payload is None:
                continue
            logger.warning(
                "DNS anomaly detected",
                extra={"extra_fields": {"domain": payload["domain"], "reason": payload["reason"]}},
            )
            emit("dns.anomaly", payload)
