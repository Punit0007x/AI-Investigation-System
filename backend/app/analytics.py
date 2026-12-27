"""Deterministic SQL analytics tools returning structured tool_cards + citations (Rev 2)."""

from __future__ import annotations

from typing import Any

from .db import get_conn
from .normalizers import normalize_phone_e164

INDICATOR_DISCLAIMER = (
    "All analytical outputs are indicators for IO verification only — not conclusions of guilt (FR-8.6)."
)


def get_number_profile(case_id: str, raw_phone: str) -> dict[str, Any]:
    phone_norm = normalize_phone_e164(raw_phone)
    params = {"case_id": case_id, "phone_raw": raw_phone, "phone_norm": phone_norm}
    if not phone_norm:
        return {
            "tool": "get_number_profile",
            "classification": "INDICATOR_FOR_VERIFICATION",
            "executed_params": params,
            "citations": [],
            "tool_cards": [],
            "disclaimer": INDICATOR_DISCLAIMER,
        }

    citations: list[dict[str, Any]] = []
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT crime_number FROM cases WHERE id = %s", (case_id,))
            crime_no = cur.fetchone()["crime_number"]

            cur.execute(
                """
                SELECT r.id, r.source_row_no, f.id AS file_id, f.file_name,
                       r.calling_norm, r.called_norm, r.raw_ts_text, r.call_ts,
                       r.duration_sec, r.call_type, r.imei, r.imsi, r.tower_location
                FROM cdr_records r
                JOIN case_files f ON f.id = r.case_file_id
                WHERE r.case_id = %s AND (r.calling_norm = %s OR r.called_norm = %s)
                ORDER BY r.call_ts ASC NULLS LAST
                """,
                (case_id, phone_norm, phone_norm),
            )
            cdr_rows = cur.fetchall()

            # Check bank narrations mentioning the canonical 10-digit suffix (UPI handles like 9123456780@okicici)
            suffix_10 = phone_norm[2:] if phone_norm.startswith("91") and len(phone_norm) == 12 else phone_norm
            cur.execute(
                """
                SELECT b.id, b.source_row_no, f.id AS file_id, f.file_name,
                       b.raw_txn_ts, b.txn_ts, b.debit, b.credit, b.balance, b.mode,
                       b.counterparty, b.narration, b.upi_ref_number
                FROM bank_transactions b
                JOIN case_files f ON f.id = b.case_file_id
                WHERE b.case_id = %s AND b.narration ILIKE %s
                ORDER BY b.txn_ts ASC NULLS LAST
                """,
                (case_id, f"%{suffix_10}%"),
            )
            bank_rows = cur.fetchall()

    if not cdr_rows and not bank_rows:
        return {
            "tool": "get_number_profile",
            "classification": "INDICATOR_FOR_VERIFICATION",
            "executed_params": params,
            "citations": [],
            "tool_cards": [],
            "disclaimer": INDICATOR_DISCLAIMER,
        }

    out_count = sum(1 for r in cdr_rows if r["calling_norm"] == phone_norm)
    in_count = sum(1 for r in cdr_rows if r["called_norm"] == phone_norm)
    total_dur = sum(r["duration_sec"] or 0 for r in cdr_rows)
    imeis = sorted({r["imei"] for r in cdr_rows if r["imei"]})
    towers = sorted({r["tower_location"] for r in cdr_rows if r["tower_location"]})

    # Attach citation tokens
    for r in cdr_rows[:25]:
        tok = f"E{len(citations) + 1}"
        citations.append({
            "token": tok, "case_id": case_id, "crime_number": crime_no,
            "file_id": str(r["file_id"]), "file_name": r["file_name"],
            "row_no": r["source_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None,
            "role_summary": f"CDR calling={r['calling_norm']} called={r['called_norm']} type={r['call_type']}",
        })
        r["citation"] = tok

    for b in bank_rows[:25]:
        tok = f"E{len(citations) + 1}"
        polarity = "DEBIT" if b["debit"] else "CREDIT"
        amt = str(b["debit"] if b["debit"] else b["credit"])
        citations.append({
            "token": tok, "case_id": case_id, "crime_number": crime_no,
            "file_id": str(b["file_id"]), "file_name": b["file_name"],
            "row_no": b["source_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None,
            "role_summary": f"BANK {polarity}={amt} counterparty={b['counterparty']}",
        })
        b["citation"] = tok

    tool_cards: list[dict[str, Any]] = [
        {
            "card_type": "kv_summary",
            "title": f"Number Profile — {phone_norm}",
            "rows": [
                {"label": "Canonical Phone (E.164)", "value": phone_norm},
                {"label": "Total CDR Records", "value": len(cdr_rows)},
                {"label": "Outgoing / Incoming", "value": f"{out_count} outgoing / {in_count} incoming"},
                {"label": "Total Duration (sec)", "value": total_dur},
                {"label": "Observed IMEIs", "value": ", ".join(imeis) or "None"},
                {"label": "Tower Locations", "value": ", ".join(towers) or "None"},
                {"label": "Linked Bank Narrations", "value": len(bank_rows)},
            ],
        }
    ]
    if cdr_rows:
        tool_cards.append({
            "card_type": "table",
            "title": "CDR Activity (Raw TS + Exact Roles)",
            "columns": ["Cite", "Calling (A-Party)", "Called (B-Party)", "Raw Time", "Dur (s)", "Type", "Tower"],
            "rows": [
                [
                    r.get("citation", ""), r["calling_norm"], r["called_norm"],
                    r["raw_ts_text"], r["duration_sec"], r["call_type"], r["tower_location"],
                ]
                for r in cdr_rows[:25]
            ],
        })
    if bank_rows:
        tool_cards.append({
            "card_type": "table",
            "title": "Linked Bank Transactions (Debit vs Credit Exact)",
            "columns": ["Cite", "Raw Time", "Debit", "Credit", "Counterparty", "Mode", "Ref"],
            "rows": [
                [
                    b.get("citation", ""), b["raw_txn_ts"],
                    str(b["debit"]) if b["debit"] is not None else "",
                    str(b["credit"]) if b["credit"] is not None else "",
                    b["counterparty"], b["mode"], b["upi_ref_number"],
                ]
                for b in bank_rows[:25]
            ],
        })

    return {
        "tool": "get_number_profile",
        "classification": "INDICATOR_FOR_VERIFICATION",
        "executed_params": params,
        "citations": citations,
        "tool_cards": tool_cards,
        "disclaimer": INDICATOR_DISCLAIMER,
    }


def get_call_rankings(
    case_id: str,
    raw_phone: str | None = None,
    window_start_hhmm: str | None = None,
    window_end_hhmm: str | None = None,
    top_n: int = 10,
) -> dict[str, Any]:
    phone_norm = normalize_phone_e164(raw_phone) if raw_phone else None
    params = {
        "case_id": case_id,
        "phone_norm": phone_norm,
        "window_start_hhmm": window_start_hhmm,
        "window_end_hhmm": window_end_hhmm,
        "top_n": top_n,
    }
    citations: list[dict[str, Any]] = []

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT crime_number FROM cases WHERE id = %s", (case_id,))
            crime_no = cur.fetchone()["crime_number"]

            # Use local IST HH:MM for human-meaningful time windows (e.g. 02:00 to 04:00)
            where_parts = ["r.case_id = %s"]
            sql_args: list[Any] = [case_id]
            if phone_norm:
                where_parts.append("(r.calling_norm = %s OR r.called_norm = %s)")
                sql_args.extend([phone_norm, phone_norm])
            if window_start_hhmm and window_end_hhmm:
                where_parts.append("to_char(r.call_ts AT TIME ZONE 'Asia/Kolkata', 'HH24:MI') BETWEEN %s AND %s")
                sql_args.extend([window_start_hhmm, window_end_hhmm])

            where_sql = " AND ".join(where_parts)
            cur.execute(
                f"""
                SELECT
                  CASE WHEN %s::text IS NOT NULL AND r.calling_norm = %s::text THEN r.called_norm
                       WHEN %s::text IS NOT NULL THEN r.calling_norm
                       ELSE r.called_norm END AS contact_norm,
                  COUNT(*) AS call_count,
                  SUM(COALESCE(r.duration_sec, 0)) AS total_duration_sec,
                  MIN(r.source_row_no) AS sample_row_no,
                  MIN(f.id::text) AS file_id,
                  MIN(f.file_name) AS file_name
                FROM cdr_records r
                JOIN case_files f ON f.id = r.case_file_id
                WHERE {where_sql}
                GROUP BY contact_norm
                ORDER BY call_count DESC, total_duration_sec DESC
                LIMIT %s
                """,
                [phone_norm, phone_norm, phone_norm, *sql_args, top_n],
            )
            top_contacts = cur.fetchall()

            cur.execute(
                f"""
                SELECT to_char(r.call_ts AT TIME ZONE 'Asia/Kolkata', 'YYYY-MM-DD') AS day_ist,
                       COUNT(*) AS call_count,
                       MIN(r.raw_ts_text) AS first_call_raw,
                       MAX(r.raw_ts_text) AS last_call_raw
                FROM cdr_records r
                WHERE {where_sql}
                GROUP BY day_ist
                ORDER BY call_count DESC, day_ist ASC
                """,
                sql_args,
            )
            daily_stats = cur.fetchall()

    for r in top_contacts:
        tok = f"E{len(citations) + 1}"
        citations.append({
            "token": tok, "case_id": case_id, "crime_number": crime_no,
            "file_id": r["file_id"], "file_name": r["file_name"],
            "row_no": r["sample_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None,
            "role_summary": f"CONTACT={r['contact_norm']} count={r['call_count']}",
        })
        r["citation"] = tok

    unique_cnt = sum(1 for r in top_contacts if r["call_count"] == 1)
    repeat_cnt = sum(1 for r in top_contacts if r["call_count"] > 1)
    tool_cards: list[dict[str, Any]] = []
    if top_contacts:
        tool_cards.append({
            "card_type": "table",
            "title": f"Top Contacts ({unique_cnt} unique / {repeat_cnt} repeat)",
            "columns": ["Cite", "Contact (E.164)", "Calls", "Total Dur (s)", "Sample File", "Sample Row"],
            "rows": [
                [r["citation"], r["contact_norm"], r["call_count"], r["total_duration_sec"], r["file_name"], r["sample_row_no"]]
                for r in top_contacts
            ],
        })
    if daily_stats:
        tool_cards.append({
            "card_type": "table",
            "title": "Busiest Days & First/Last Calls (IST)",
            "columns": ["Date (IST)", "Calls", "First Call (Raw)", "Last Call (Raw)"],
            "rows": [[d["day_ist"], d["call_count"], d["first_call_raw"], d["last_call_raw"]] for d in daily_stats],
        })

    return {
        "tool": "get_call_rankings",
        "classification": "INDICATOR_FOR_VERIFICATION",
        "executed_params": params,
        "citations": citations,
        "tool_cards": tool_cards,
        "disclaimer": INDICATOR_DISCLAIMER,
    }


def correlate_calls_and_bank(case_id: str, window_minutes: int = 60) -> dict[str, Any]:
    params = {"case_id": case_id, "window_minutes": window_minutes}
    citations: list[dict[str, Any]] = []

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT crime_number FROM cases WHERE id = %s", (case_id,))
            crime_no = cur.fetchone()["crime_number"]

            # Strictly compares UTC-normalized timestamps (call_ts vs txn_ts)
            cur.execute(
                """
                SELECT
                  c.source_row_no AS cdr_row_no, fc.id AS cdr_file_id, fc.file_name AS cdr_file_name,
                  c.calling_norm, c.called_norm, c.raw_ts_text AS cdr_raw_ts, c.call_ts, c.duration_sec,
                  b.source_row_no AS bank_row_no, fb.id AS bank_file_id, fb.file_name AS bank_file_name,
                  b.raw_txn_ts AS bank_raw_ts, b.txn_ts, b.debit, b.credit, b.counterparty, b.narration,
                  ROUND(EXTRACT(EPOCH FROM (b.txn_ts - c.call_ts)) / 60.0, 1) AS delta_min
                FROM cdr_records c
                JOIN case_files fc ON fc.id = c.case_file_id
                JOIN bank_transactions b
                  ON b.case_id = c.case_id
                 AND b.txn_ts IS NOT NULL
                 AND c.call_ts IS NOT NULL
                 AND ABS(EXTRACT(EPOCH FROM (b.txn_ts - c.call_ts))) <= (%s * 60)
                JOIN case_files fb ON fb.id = b.case_file_id
                WHERE c.case_id = %s
                ORDER BY ABS(EXTRACT(EPOCH FROM (b.txn_ts - c.call_ts))) ASC
                LIMIT 30
                """,
                (window_minutes, case_id),
            )
            pairs = cur.fetchall()

    table_rows: list[list[Any]] = []
    for p in pairs:
        tc = f"E{len(citations) + 1}"
        citations.append({
            "token": tc, "case_id": case_id, "crime_number": crime_no,
            "file_id": str(p["cdr_file_id"]), "file_name": p["cdr_file_name"],
            "row_no": p["cdr_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None,
            "role_summary": f"CDR calling={p['calling_norm']} called={p['called_norm']}",
        })
        tb = f"E{len(citations) + 1}"
        pol = "DEBIT" if p["debit"] else "CREDIT"
        amt = str(p["debit"] if p["debit"] else p["credit"])
        citations.append({
            "token": tb, "case_id": case_id, "crime_number": crime_no,
            "file_id": str(p["bank_file_id"]), "file_name": p["bank_file_name"],
            "row_no": p["bank_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None,
            "role_summary": f"BANK {pol}={amt} counterparty={p['counterparty']}",
        })
        table_rows.append([
            f"{tc} ↔ {tb}",
            f"{p['calling_norm']} → {p['called_norm']}",
            p["cdr_raw_ts"],
            f"{pol}: ₹{amt}",
            p["counterparty"],
            p["bank_raw_ts"],
            f"{p['delta_min']:+} min",
        ])

    tool_cards = []
    if table_rows:
        tool_cards.append({
            "card_type": "table",
            "title": f"Calls ↔ Bank Transactions within ±{window_minutes} min (UTC-normalized)",
            "columns": ["Cites", "Calling → Called", "Call Time", "Debit/Credit", "Counterparty", "Txn Time", "Δ Min"],
            "rows": table_rows,
        })

    return {
        "tool": "correlate_calls_and_bank",
        "classification": "INDICATOR_FOR_VERIFICATION",
        "executed_params": params,
        "citations": citations,
        "tool_cards": tool_cards,
        "disclaimer": INDICATOR_DISCLAIMER,
    }
