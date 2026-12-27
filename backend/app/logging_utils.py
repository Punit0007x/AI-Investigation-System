"""Zero-case-data operational logging (Section 16 Security).

Only allow-listed non-sensitive metadata keys are emitted to app.log.
Never logs phone numbers, names, bank narrations, prompts, file contents, or locals.
"""

from __future__ import annotations

import json
import logging
from datetime import datetime, timezone
from typing import Any

from .config import LOGS_DIR

ALLOWED_KEYS = frozenset(
    {
        "event_code",
        "request_id",
        "duration_ms",
        "status_code",
        "error_class",
        "component",
        "count",
    }
)


class SafeJsonFormatter(logging.Formatter):
    def format(self, record: logging.LogRecord) -> str:
        payload: dict[str, Any] = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "level": record.levelname,
            "event_code": getattr(record, "event_code", record.msg if record.msg.isidentifier() else "APP_EVENT"),
        }
        extra = getattr(record, "safe_fields", None)
        if isinstance(extra, dict):
            for k, v in extra.items():
                if k in ALLOWED_KEYS and isinstance(v, (str, int, float, bool, type(None))):
                    payload[k] = v
        return json.dumps(payload, ensure_ascii=True)


def get_safe_logger() -> logging.Logger:
    logger = logging.getLogger("ai_investigation.safe")
    if logger.handlers:
        return logger
    logger.setLevel(logging.INFO)
    logger.propagate = False
    log_file = LOGS_DIR / "app.log"
    handler = logging.FileHandler(log_file, encoding="utf-8")
    handler.setFormatter(SafeJsonFormatter())
    logger.addHandler(handler)
    return logger


def log_event(event_code: str, level: int = logging.INFO, **safe_fields: Any) -> None:
    filtered = {k: v for k, v in safe_fields.items() if k in ALLOWED_KEYS}
    get_safe_logger().log(level, event_code, extra={"event_code": event_code, "safe_fields": filtered})
