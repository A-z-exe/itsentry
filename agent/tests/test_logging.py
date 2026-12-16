"""Tests for the agent JSON logging helpers."""

from __future__ import annotations

import json
import logging

from sentinel_agent.utils.logging import JsonFormatter, configure_logging, log_event


def _record(**kwargs: object) -> logging.LogRecord:
    return logging.LogRecord(
        name="sentinel.test",
        level=logging.INFO,
        pathname=__file__,
        lineno=1,
        msg="hello %s",
        args=("world",),
        exc_info=kwargs.get("exc_info"),  # type: ignore[arg-type]
    )


def test_formatter_renders_json_with_extra_fields() -> None:
    record = _record()
    record.extra_fields = {"host_id": "PC-1", "count": 2}  # type: ignore[attr-defined]
    data = json.loads(JsonFormatter().format(record))
    assert data["level"] == "INFO"
    assert data["logger"] == "sentinel.test"
    assert data["message"] == "hello world"
    assert data["host_id"] == "PC-1"
    assert data["count"] == 2
    assert "ts" in data
    assert "exc_info" not in data


def test_formatter_includes_exception_text() -> None:
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        import sys

        record = _record(exc_info=sys.exc_info())
    data = json.loads(JsonFormatter().format(record))
    assert "RuntimeError: boom" in data["exc_info"]


def test_configure_logging_and_log_event(capsys) -> None:
    configure_logging("info")
    logger = logging.getLogger("sentinel.test.log")
    log_event(logger, logging.WARNING, "careful", host_id="PC-9")
    captured = capsys.readouterr().out.strip().splitlines()
    payload = json.loads(captured[-1])
    assert payload["level"] == "WARNING"
    assert payload["message"] == "careful"
    assert payload["host_id"] == "PC-9"
    assert logger.isEnabledFor(logging.INFO)


def test_formatter_ignores_non_dict_extra_fields() -> None:
    record = _record()
    record.extra_fields = ["not", "a", "dict"]  # type: ignore[attr-defined]
    data = json.loads(JsonFormatter().format(record))
    assert "0" not in data
