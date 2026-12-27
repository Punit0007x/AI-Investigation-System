"""Canonical normalization & read-only evidence hashing helpers (Rev 2)."""

from __future__ import annotations

import hashlib
import os
import re
from datetime import datetime, timezone
from pathlib import Path
from zoneinfo import ZoneInfo

CHUNK_SIZE = 4 * 1024 * 1024  # 4 MB streaming hash

_INDIAN_10_RE = re.compile(r"^[6-9]\d{9}$")
_INDIAN_010_RE = re.compile(r"^0[6-9]\d{9}$")

_TS_FORMATS = (
    "%Y-%m-%d %H:%M:%S",
    "%Y-%m-%d %H:%M",
    "%Y-%m-%dT%H:%M:%S",
    "%d-%m-%Y %H:%M:%S",
    "%d/%m/%Y %H:%M:%S",
    "%d-%m-%Y %H:%M",
    "%d/%m/%Y %H:%M",
    "%d-%b-%Y %H:%M:%S",
    "%d-%b-%y %H:%M:%S",
    "%Y-%m-%d",
    "%d-%m-%Y",
    "%d/%m/%Y",
)


def normalize_phone_e164(raw: str | None) -> str | None:
    """Single canonical format: E.164 digits WITHOUT leading '+'.

    Indian mobile numbers normalize to '91' + 10 digits (e.g. '919876543210').
    """
    if not raw:
        return None
    digits = re.sub(r"\D", "", str(raw))
    if not digits:
        return None
    if len(digits) == 10 and _INDIAN_10_RE.match(digits):
        return f"91{digits}"
    if len(digits) == 11 and _INDIAN_010_RE.match(digits):
        return f"91{digits[1:]}"
    if len(digits) == 14 and digits.startswith("0091"):
        return digits[2:]
    if digits.startswith("00") and len(digits) > 9:
        return digits[2:]
    if 7 <= len(digits) <= 15:
        return digits
    return None


def parse_timestamp_to_utc(raw_text: str | None, source_tz_name: str = "Asia/Kolkata") -> datetime | None:
    """Parse raw timestamp string using source timezone and convert to UTC."""
    if not raw_text:
        return None
    text = str(raw_text).strip()
    if not text:
        return None
    # Handle ISO strings with explicit offset / Z
    try:
        iso_candidate = text.replace("Z", "+00:00")
        dt = datetime.fromisoformat(iso_candidate)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=ZoneInfo(source_tz_name))
        return dt.astimezone(timezone.utc)
    except ValueError:
        pass

    tz = ZoneInfo(source_tz_name)
    for fmt in _TS_FORMATS:
        try:
            dt = datetime.strptime(text, fmt)
            return dt.replace(tzinfo=tz).astimezone(timezone.utc)
        except ValueError:
            continue
    return None


def sha256_file_readonly(path: Path) -> tuple[str, int]:
    """Compute SHA-256 of raw file bytes via read-only OS file descriptor (FR-4.1, FR-4.2)."""
    flags = os.O_RDONLY | getattr(os, "O_BINARY", 0)
    fd = os.open(str(path), flags)
    hasher = hashlib.sha256()
    total = 0
    try:
        while True:
            chunk = os.read(fd, CHUNK_SIZE)
            if not chunk:
                break
            hasher.update(chunk)
            total += len(chunk)
    finally:
        os.close(fd)
    return hasher.hexdigest(), total
