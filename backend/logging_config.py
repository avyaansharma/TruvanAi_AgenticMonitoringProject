"""Structured logging configuration supporting human-readable text and JSON lines."""

from __future__ import annotations

from datetime import datetime, timezone
import json
import logging
from typing import Any, Dict

_STANDARD_RECORD_ATTRS = frozenset(
    {
        "args",
        "asctime",
        "created",
        "exc_info",
        "exc_text",
        "filename",
        "funcName",
        "levelname",
        "levelno",
        "lineno",
        "message",
        "module",
        "msecs",
        "msg",
        "name",
        "pathname",
        "process",
        "processName",
        "relativeCreated",
        "stack_info",
        "taskName",
        "thread",
        "threadName",
    }
)


class JsonLogFormatter(logging.Formatter):
    """Format log records as single-line JSON objects with timestamp, level, logger, message, and extra."""

    def format(self, record: logging.LogRecord) -> str:
        extra: Dict[str, Any] = {
            k: v
            for k, v in record.__dict__.items()
            if k not in _STANDARD_RECORD_ATTRS and not k.startswith("_")
        }
        payload: Dict[str, Any] = {
            "timestamp": datetime.fromtimestamp(record.created, tz=timezone.utc).isoformat(),
            "level": record.levelname,
            "logger": record.name,
            "message": record.getMessage(),
            "extra": extra,
        }
        if record.exc_info:
            payload["exception"] = self.formatException(record.exc_info)
        return json.dumps(payload, default=str)


def configure_logging(log_format: str = "text", level: str = "INFO") -> None:
    """Configure root Python logging for either structured JSON lines or plain text."""
    numeric_level = getattr(logging, str(level or "INFO").strip().upper(), logging.INFO)
    if not isinstance(numeric_level, int):
        numeric_level = logging.INFO

    fmt_mode = str(log_format or "text").strip().lower()
    handler = logging.StreamHandler()
    if fmt_mode == "json":
        handler.setFormatter(JsonLogFormatter())
    else:
        handler.setFormatter(
            logging.Formatter("%(asctime)s %(levelname)s %(name)s: %(message)s")
        )

    root_logger = logging.getLogger()
    root_logger.handlers = [handler]
    root_logger.setLevel(numeric_level)
