"""Multi-pass PII Anonymisation Pipeline with raw-view audit logging & dual sign-off (FR-15.6)."""

from __future__ import annotations

import hashlib
import json
import re
import uuid
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import DATA_ROOT
from .db import get_conn
from .security import write_audit_event

EXPORTS_DIR = DATA_ROOT / "exports"
_PENDING_PREVIEWS: dict[str, dict[str, Any]] = {}

_PII_PATTERNS: list[tuple[str, re.Pattern[str]]] = [
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b")),
    ("UPI_ID", re.compile(r"\b[A-Za-z0-9._-]{3,}@(okicici|okaxis|okhdfcbank|oksbi|ybl|ibl|axl|paytm|upi)\b", re.I)),
    ("AADHAAR", re.compile(r"\b\d{4}[\s-]?\d{4}[\s-]?\d{4}\b")),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b")),
    ("IFSC", re.compile(r"\b[A-Z]{4}0[A-Z0-9]{6}\b")),
    ("IMEI", re.compile(r"\b\d{15}\b")),
    ("PHONE", re.compile(r"(?:\+?91[\s-]?)?[6-9]\d{4}[\s-]?\d{5}\b|\b91[6-9]\d{9}\b")),
    ("IP", re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")),
    ("BANK_ACCT", re.compile(r"\b\d{11,18}\b")),
]


def _redact_text(
    text: str,
    known_terms: list[tuple[str, str]],
    token_map: dict[str, str],
    counts: dict[str, int],
) -> str:
    result = text
    # Pass 1: Known case entities (longest first)
    for raw_val, label in sorted(known_terms, key=lambda x: len(x[0]), reverse=True):
        if len(raw_val) < 3:
            continue
        if raw_val.lower() in result.lower():
            key = f"{label}:{raw_val.lower()}"
            if key not in token_map:
                idx = sum(1 for k in token_map if k.startswith(f"{label}:")) + 1
                token_map[key] = f"[{label}_{idx}]"
            result = re.sub(re.escape(raw_val), token_map[key], result, flags=re.I)
            counts[label] = counts.get(label, 0) + 1

    # Pass 2: Regex structured identifiers
    for label, pattern in _PII_PATTERNS:
        def _repl(m: re.Match[str]) -> str:
            val = m.group(0)
            key = f"{label}:{val.lower()}"
            if key not in token_map:
                idx = sum(1 for k in token_map if k.startswith(f"{label}:")) + 1
                token_map[key] = f"[{label}_{idx}]"
            counts[label] = counts.get(label, 0) + 1
            return token_map[key]
        result = pattern.sub(_repl, result)
    return result


def build_anonymised_preview(
    *,
    admin_user: dict[str, Any],
    case_id: str,
    include_chat: bool = True,
    extra_terms: list[str] | None = None,
) -> dict[str, Any]:
    known_terms: list[tuple[str, str]] = []
    texts: list[dict[str, str]] = []

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT crime_number, station, district, description FROM cases WHERE id = %s", (case_id,))
            case = cur.fetchone()
            if not case:
                raise ValueError("Case not found.")
            known_terms.extend([
                (case["crime_number"], "CASE_NO"),
                (case["station"], "STATION"),
                (case["district"], "DISTRICT"),
            ])

            cur.execute("SELECT DISTINCT entity_type, display_value, normalized_value FROM case_entities WHERE case_id = %s", (case_id,))
            for ent in cur.fetchall():
                known_terms.append((ent["display_value"], ent["entity_type"]))
                known_terms.append((ent["normalized_value"], ent["entity_type"]))

            cur.execute("SELECT name, father_spouse_name, address, id_number FROM caf_records WHERE case_id = %s", (case_id,))
            for c in cur.fetchall():
                for col, lbl in [("name", "NAME"), ("father_spouse_name", "NAME"), ("address", "ADDRESS"), ("id_number", "ID")]:
                    if c[col]:
                        known_terms.append((c[col], lbl))

            for t in extra_terms or []:
                if t.strip():
                    known_terms.append((t.strip(), "CUSTOM"))

            if include_chat:
                cur.execute("SELECT role, content_text FROM chat_messages WHERE case_id = %s ORDER BY id ASC", (case_id,))
                for m in cur.fetchall():
                    texts.append({"source": f"chat:{m['role']}", "raw": m["content_text"]})

            # Audit-log that Admin triggered preview touching case data (transparency control!)
            now_utc = datetime.now(timezone.utc)
            write_audit_event(
                event_type="ANON_PREVIEW_RAW_VIEW",
                user=admin_user,
                case_id=case_id,
                details={"items_count": len(texts)},
                conn=conn,
            )

    token_map: dict[str, str] = {}
    counts: dict[str, int] = {}
    redacted_items = [
        {"source": item["source"], "redacted": _redact_text(item["raw"], known_terms, token_map, counts)}
        for item in texts
    ]

    # Residual leak check: verify no exact known term remains in redacted text
    residual_hits: list[str] = []
    combined_redacted = "\n".join(x["redacted"] for x in redacted_items).lower()
    for raw_val, label in known_terms:
        if len(raw_val) >= 5 and raw_val.lower() in combined_redacted:
            residual_hits.append(f"{label}:{raw_val[:3]}***")

    preview_id = str(uuid.uuid4())
    _PENDING_PREVIEWS[preview_id] = {
        "case_id": case_id,
        "admin_raw_viewed_at": now_utc.isoformat(),
        "redacted_items": redacted_items,
        "redaction_counts": counts,
        "residual_hits": sorted(set(residual_hits)),
        "pii_check_passed": len(residual_hits) == 0,
    }
    return {
        "preview_id": preview_id,
        "pii_check_passed": len(residual_hits) == 0,
        "residual_hits": sorted(set(residual_hits)),
        "redaction_counts": counts,
        "redacted_items": redacted_items,
        "manual_review_warning": (
            "Automated redaction cannot guarantee 100% recall on free-text names/addresses, "
            "especially Tamil morphology/transliterations. Manual line-by-line review is required."
        ),
    }


def export_anonymised_bundle(
    *,
    admin_user: dict[str, Any],
    preview_id: str,
    admin_confirmed_no_pii: bool,
    io_signoff_user_id: str | None = None,
) -> dict[str, Any]:
    if not admin_confirmed_no_pii:
        raise ValueError("Admin must explicitly confirm manual PII review before export.")
    prev = _PENDING_PREVIEWS.get(preview_id)
    if not prev:
        raise ValueError("Preview ID not found or expired.")
    if not prev["pii_check_passed"]:
        raise ValueError(f"Export blocked — residual raw entity tokens detected: {', '.join(prev['residual_hits'][:5])}")

    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    bundle = {
        "exported_at": datetime.now(timezone.utc).isoformat(),
        "redaction_counts": prev["redaction_counts"],
        "residual_risk_note": "Manually inspected; automated redaction is assistive only (FR-15.6).",
        "items": prev["redacted_items"],
    }
    raw_bytes = json.dumps(bundle, indent=2, ensure_ascii=False).encode("utf-8")
    sha_hex = hashlib.sha256(raw_bytes).hexdigest()
    out_path = EXPORTS_DIR / f"anonymised_{preview_id[:8]}.json"
    out_path.write_bytes(raw_bytes)

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO anonymised_exports
                  (case_id, exported_by, bundle_sha256, redaction_counts, pii_check_passed,
                   admin_raw_viewed_at, admin_signoff_at, io_signoff_by, io_signoff_at, storage_rel_path)
                VALUES (%s, %s, %s, %s::jsonb, TRUE, %s, now(), %s, %s, %s)
                RETURNING *
                """,
                (
                    prev["case_id"],
                    admin_user["id"],
                    sha_hex,
                    json.dumps(prev["redaction_counts"]),
                    prev["admin_raw_viewed_at"],
                    io_signoff_user_id,
                    datetime.now(timezone.utc) if io_signoff_user_id else None,
                    str(out_path.name),
                ),
            )
            row = cur.fetchone()
            write_audit_event(
                event_type="ANON_EXPORT_DOWNLOAD",
                user=admin_user,
                case_id=prev["case_id"],
                source_file_ref=f"{out_path.name} sha256:{sha_hex}",
                details={"dual_signoff": bool(io_signoff_user_id), "counts": prev["redaction_counts"]},
                conn=conn,
            )

    _PENDING_PREVIEWS.pop(preview_id, None)
    return {"export_record": row, "file_path": str(out_path), "sha256": sha_hex}
