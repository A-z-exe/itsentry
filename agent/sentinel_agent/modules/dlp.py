"""Data Loss Prevention (DLP): scan text for secrets and sensitive patterns.

The scanner looks for private keys, cloud access keys, payment-card numbers
(Luhn-checked), national IDs, IBANs and secret assignments. Matches are masked
before leaving the endpoint so raw secrets never appear in telemetry. File
collection is opt-in through ``dlp_paths``; matching files emit a
``dlp.violation`` event with the path, pattern name and masked sample.
"""

from __future__ import annotations

import hashlib
import logging
import os
import re
import threading
from collections.abc import Callable, Iterable, Iterator
from pathlib import Path
from typing import Any

logger = logging.getLogger(__name__)

MAX_DLP_FILES = 500
TEXT_SNIFF_BYTES = 4096

PRIVATE_KEY_RE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----")
AWS_KEY_RE = re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b")
CARD_RE = re.compile(r"\b(?:\d[ -]?){13,19}\b")
IBAN_RE = re.compile(r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b")
SECRET_RE = re.compile(
    r"(?i)\b(?:api[_-]?key|secret|token|password|passwd)\b\s*[:=]\s*['\"]?([A-Za-z0-9_\-./+]{12,})"
)
IRAN_ID_RE = re.compile(r"\b\d{10}\b")

PATTERN_SEVERITY: dict[str, str] = {
    "private_key": "critical",
    "aws_access_key": "critical",
    "credit_card": "high",
    "iran_national_id": "high",
    "iban": "high",
    "secret_assignment": "high",
}


def mask_secret(value: str) -> str:
    """Mask a matched secret, keeping a short prefix/suffix for recognition."""
    text = str(value)
    if len(text) <= 6:
        return "*" * len(text)
    return f"{text[:3]}{'*' * max(4, len(text) - 5)}{text[-2:]}"


def luhn_valid(digits: str) -> bool:
    """Return True when a digit string passes the Luhn checksum."""
    clean = [int(ch) for ch in digits if ch.isdigit()]
    if not 13 <= len(clean) <= 19:
        return False
    total = 0
    parity = len(clean) % 2
    for index, digit in enumerate(clean):
        if index % 2 == parity:
            digit *= 2
            if digit > 9:
                digit -= 9
        total += digit
    return total % 10 == 0


def valid_iran_national_id(value: str) -> bool:
    """Validate the Iranian 10-digit national ID checksum."""
    if not (len(value) == 10 and value.isdigit()):
        return False
    if len(set(value)) == 1:
        return False
    check = int(value[9])
    total = sum(int(value[i]) * (10 - i) for i in range(9))
    remainder = total % 11
    return check == remainder if remainder < 2 else check == 11 - remainder


def scan_text(text: str) -> list[dict[str, Any]]:
    """Find DLP violations in text; matches are masked in the result."""
    source = text or ""
    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str]] = set()

    def add(pattern: str, raw: str) -> None:
        masked = mask_secret(raw)
        key = (pattern, masked)
        if key in seen:
            return
        seen.add(key)
        findings.append(
            {"pattern": pattern, "match": masked, "severity": PATTERN_SEVERITY[pattern]}
        )

    for match in PRIVATE_KEY_RE.finditer(source):
        add("private_key", match.group(0))
    for match in AWS_KEY_RE.finditer(source):
        add("aws_access_key", match.group(0))
    for match in CARD_RE.finditer(source):
        candidate = match.group(0)
        if luhn_valid(candidate):
            add("credit_card", candidate)
    for match in IBAN_RE.finditer(source):
        add("iban", match.group(0))
    for match in SECRET_RE.finditer(source):
        add("secret_assignment", match.group(1))
    for match in IRAN_ID_RE.finditer(source):
        candidate = match.group(0)
        if valid_iran_national_id(candidate):
            add("iran_national_id", candidate)
    return findings


def iter_text_files(
    paths: Iterable[str | os.PathLike[str]], max_bytes: int, max_files: int = MAX_DLP_FILES
) -> Iterator[tuple[str, str]]:
    """Yield ``(path, text)`` for readable text files under ``paths``."""
    candidates: list[Path] = []
    for raw in paths:
        root = Path(raw).expanduser()
        try:
            if root.is_file():
                candidates.append(root)
            elif root.is_dir():
                for entry in sorted(root.rglob("*")):
                    if entry.is_file() and not entry.is_symlink():
                        candidates.append(entry)
                        if len(candidates) >= max_files:
                            break
        except OSError:
            continue
        if len(candidates) >= max_files:
            break
    for path in candidates[:max_files]:
        try:
            with path.open("rb") as handle:
                data = handle.read(max_bytes)
        except OSError:
            continue
        if b"\x00" in data[:TEXT_SNIFF_BYTES]:
            continue  # binary content
        text = data.decode("utf-8", errors="ignore")
        if text:
            yield str(path), text


class DlpMonitor:
    """De-duplicate scanned content per path and return violation payloads."""

    def __init__(self) -> None:
        self._seen: dict[str, str] = {}
        self._lock = threading.Lock()

    def reset(self) -> None:
        with self._lock:
            self._seen.clear()

    def inspect(self, path: str, text: str) -> list[dict[str, Any]]:
        """Scan ``text`` and return payloads unless identical content was seen."""
        digest = hashlib.sha1((text or "").encode("utf-8", errors="ignore")).hexdigest()
        with self._lock:
            if self._seen.get(path) == digest:
                return []
            self._seen[path] = digest
        findings = scan_text(text)
        size = len((text or "").encode("utf-8", errors="ignore"))
        return [{**finding, "path": str(path), "file_size": size} for finding in findings]


def collect_changed_texts(
    config: Any,
    state: dict[str, tuple[int, int]] | None = None,
    *,
    extractions: dict[str, str] | None = None,
) -> list[tuple[str, str]]:
    """Return ``(path, text)`` for files created or changed since last call.

    ``extractions`` may carry pre-read contents (used by tests and clipboard
    integrations); those bypass filesystem reads.
    """
    seen = state if state is not None else {}
    current: set[str] = set()
    results: list[tuple[str, str]] = []
    paths = list(getattr(config, "dlp_paths", []) or [])
    max_bytes = int(getattr(config, "dlp_max_file_bytes", 1_048_576))
    try:
        entries = list(iter_text_files(paths, max_bytes))
    except Exception:
        logger.exception("DLP file collection failed")
        entries = []
    for path, text in entries:
        current.add(path)
        try:
            stat = Path(path).stat()
        except OSError:
            continue
        signature = (int(stat.st_mtime_ns), int(stat.st_size))
        if seen.get(path) == signature:
            continue
        seen[path] = signature
        results.append((path, text))
    for path in list(seen):
        if paths and path not in current and path not in (extractions or {}):
            seen.pop(path, None)
    if extractions:
        for path, text in extractions.items():
            results.append((path, text))
    return results


def run(
    config: Any,
    emit: Callable[[str, dict[str, Any]], None],
    stop_event: threading.Event,
    *,
    provider: Callable[[], list[tuple[str, str]]] | None = None,
    monitor: DlpMonitor | None = None,
) -> None:
    """Poll for changed files and emit ``dlp.violation`` for sensitive matches."""
    if not getattr(config, "dlp_enabled", False):
        stop_event.wait()
        return
    tracker = monitor or DlpMonitor()
    interval = float(getattr(config, "dlp_interval_sec", 10.0))
    state: dict[str, tuple[int, int]] = {}
    collect = provider or (lambda: collect_changed_texts(config, state))
    while not stop_event.wait(interval):
        try:
            items = collect()
        except Exception:
            logger.exception("DLP collection failed")
            continue
        for path, text in items:
            payloads = tracker.inspect(str(path), text)
            for payload in payloads:
                logger.warning(
                    "DLP violation detected",
                    extra={
                        "extra_fields": {
                            "path": payload["path"],
                            "pattern": payload["pattern"],
                        }
                    },
                )
                emit("dlp.violation", payload)


def read_text_for_scan(path: str | os.PathLike[str], max_bytes: int = 1_048_576) -> str:
    """Read a file for DLP scanning (binary or unreadable files yield ``""``)."""
    for scanned_path, text in iter_text_files([path], max_bytes, max_files=1):
        if scanned_path == str(Path(path)):
            return text
    return ""


__all__ = [
    "DlpMonitor",
    "PATTERN_SEVERITY",
    "collect_changed_texts",
    "iter_text_files",
    "luhn_valid",
    "mask_secret",
    "read_text_for_scan",
    "run",
    "scan_text",
    "valid_iran_national_id",
]
