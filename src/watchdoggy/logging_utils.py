from __future__ import annotations

import json
import logging
import sys
from typing import Any

from .clock import Clock, SystemClock, utc_iso
from .util import redact_value


class JsonFormatter(logging.Formatter):
    def __init__(self, clock: Clock | None = None) -> None:
        super().__init__()
        self._clock = clock or SystemClock()

    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": utc_iso(self._clock.utcnow()),
            "level": record.levelname,
            "event": record.getMessage(),
        }
        extra = getattr(record, "fields", None)
        if isinstance(extra, dict):
            payload["fields"] = redact_value("", extra)
        if record.exc_info and record.exc_info[0] is not None:
            payload["exception"] = self.formatException(record.exc_info)
        try:
            return json.dumps(payload, default=str, ensure_ascii=False)
        except (TypeError, ValueError):
            return json.dumps({"ts": payload["ts"], "level": payload["level"], "event": str(record.getMessage())})


class SafeHandler(logging.Handler):
    """Wraps another handler so a failing sink never crashes the daemon."""

    def __init__(self, wrapped: logging.Handler) -> None:
        super().__init__()
        self._wrapped = wrapped

    def emit(self, record: logging.LogRecord) -> None:
        try:
            self._wrapped.emit(record)
        except Exception:  # noqa: BLE001 - deliberately swallow sink failures
            pass

    def setFormatter(self, fmt: logging.Formatter) -> None:  # noqa: N802 - match API
        super().setFormatter(fmt)
        self._wrapped.setFormatter(fmt)

    def close(self) -> None:
        try:
            self._wrapped.close()
        finally:
            super().close()


def configure_logging(level: str = "INFO", clock: Clock | None = None, stream=None) -> logging.Logger:
    logger = logging.getLogger("watchdoggy")
    logger.setLevel(getattr(logging, level.upper(), logging.INFO))
    logger.propagate = False
    for existing in list(logger.handlers):
        logger.removeHandler(existing)
    handler = logging.StreamHandler(stream if stream is not None else sys.stderr)
    handler.setFormatter(JsonFormatter(clock))
    logger.addHandler(SafeHandler(handler))
    return logger


def get_logger() -> logging.Logger:
    return logging.getLogger("watchdoggy")


class EventLog:
    """Thin wrapper adding structured fields to a log call."""

    def __init__(self, logger: logging.Logger | None = None) -> None:
        self._log = logger or get_logger()

    def _emit(self, level: int, event: str, **fields: Any) -> None:
        try:
            self._log.log(level, event, extra={"fields": fields})
        except Exception:  # noqa: BLE001 - logging must never crash the daemon
            pass

    def debug(self, event: str, **fields: Any) -> None:
        self._emit(logging.DEBUG, event, **fields)

    def info(self, event: str, **fields: Any) -> None:
        self._emit(logging.INFO, event, **fields)

    def warning(self, event: str, **fields: Any) -> None:
        self._emit(logging.WARNING, event, **fields)

    def error(self, event: str, **fields: Any) -> None:
        self._emit(logging.ERROR, event, **fields)

    def critical(self, event: str, **fields: Any) -> None:
        self._emit(logging.CRITICAL, event, **fields)
