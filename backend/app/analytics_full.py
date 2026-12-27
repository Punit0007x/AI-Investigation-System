"""Full FR-8 / FR-9 / FR-2.4 Analytics, CGNAT-tiered IP correlation, gaps & bounded workflows."""

from __future__ import annotations

import json
import math
from decimal import Decimal
from typing import Any

from .analytics import INDICATOR_DISCLAIMER, correlate_calls_and_bank, get_call_rankings, get_number_profile
from .db import get_conn
from .normalizers import normalize_phone_e164
from .security import write_audit_event


def correlate_ip_addresses(case_id: str, owner_user_id: str, window_seconds: int = 300) -> dict[str, Any]:
    """CGNAT-aware tiered IP matching via PostgreSQL find_ip_correlations()."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM find_ip_correlations(%s, %s, %s)", (owner_user_id, case_id, window_seconds))
            rows = cur.fetchall()
    citations = []
    tbl_rows = []
    for r in rows:
        t1 = f"E{len(citations)+1}"
        citations.append({"token": t1, "case_id": case_id, "crime_number": "", "file_id": "", "file_name": r["source_file_name"], "row_no": r["source_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None})
        t2 = f"E{len(citations)+1}"
        citations.append({"token": t2, "case_id": str(r["matched_case_id"]), "crime_number": r["matched_crime_no"], "file_id": "", "file_name": r["matched_file_name"], "row_no": r["matched_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None})
        tbl_rows.append([
            f"{t1} ↔ {t2}", str(r["ip_address"]), r["match_tier"],
            f"{r['source_port'] or 'N/A'} ↔ {r['matched_port'] or 'N/A'}",
            r["matched_crime_no"], r["cgnat_warning"],
        ])
    cards = [{
        "card_type": "table",
        "title": f"CGNAT-Tiered IP Correlations (±{window_seconds}s window)",
        "columns": ["Cites", "IP Address", "Match Tier", "Ports", "Matched Case", "Caution"],
        "rows": tbl_rows,
    }] if tbl_rows else []
    return {
        "tool": "correlate_ip_addresses",
        "classification": "INDICATOR_FOR_VERIFICATION",
        "executed_params": {"case_id": case_id, "window_seconds": window_seconds},
        "citations": citations,
        "tool_cards": cards,
        "disclaimer": INDICATOR_DISCLAIMER,
    }


def detect_telecom_patterns(case_id: str, night_start: str = "22:00", night_end: str = "05:00") -> dict[str, Any]:
    """FR-8.4: Call forwarding, night-time activity, and daily activity spikes (z-score)."""
    citations = []
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT crime_number FROM cases WHERE id = %s", (case_id,))
            crime_no = cur.fetchone()["crime_number"]
            cur.execute(
                """
                SELECT r.source_row_no, f.id AS file_id, f.file_name, r.calling_norm, r.called_norm,
                       r.raw_ts_text, r.duration_sec, r.call_type
                FROM cdr_records r JOIN case_files f ON f.id = r.case_file_id
                WHERE r.case_id = %s AND (r.is_forwarded = TRUE OR r.call_type ILIKE '%%forward%%')
                ORDER BY r.call_ts ASC LIMIT 30
                """,
                (case_id,),
            )
            forwarded = cur.fetchall()

            cur.execute(
                """
                SELECT r.source_row_no, f.id AS file_id, f.file_name, r.calling_norm, r.called_norm,
                       r.raw_ts_text, r.duration_sec
                FROM cdr_records r JOIN case_files f ON f.id = r.case_file_id
                WHERE r.case_id = %s
                  AND (to_char(r.call_ts AT TIME ZONE 'Asia/Kolkata', 'HH24:MI') >= %s
                       OR to_char(r.call_ts AT TIME ZONE 'Asia/Kolkata', 'HH24:MI') <= %s)
                ORDER BY r.call_ts ASC LIMIT 30
                """,
                (case_id, night_start, night_end),
            )
            night_calls = cur.fetchall()

            cur.execute(
                """
                SELECT to_char(call_ts AT TIME ZONE 'Asia/Kolkata', 'YYYY-MM-DD') AS day_ist, COUNT(*) AS cnt
                FROM cdr_records WHERE case_id = %s AND call_ts IS NOT NULL
                GROUP BY day_ist ORDER BY day_ist
                """,
                (case_id,),
            )
            daily = cur.fetchall()

    counts = [d["cnt"] for d in daily]
    spikes = []
    if len(counts) >= 2:
        mean = sum(counts) / len(counts)
        var = sum((x - mean) ** 2 for x in counts) / len(counts)
        std = math.sqrt(var) if var > 0 else 0
        for d in daily:
            z = (d["cnt"] - mean) / std if std > 0 else 0.0
            if z >= 1.2 or (std == 0 and False):
                spikes.append([d["day_ist"], d["cnt"], f"{z:.2f}"])

    cards = []
    if forwarded:
        rows = []
        for r in forwarded:
            tok = f"E{len(citations)+1}"
            citations.append({"token": tok, "case_id": case_id, "crime_number": crime_no, "file_id": str(r["file_id"]), "file_name": r["file_name"], "row_no": r["source_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None})
            rows.append([tok, f"{r['calling_norm']} → {r['called_norm']}", r["raw_ts_text"], r["duration_sec"], r["call_type"]])
        cards.append({"card_type": "table", "title": "Indicator: Call Forwarding Detected", "columns": ["Cite", "Calling → Called", "Raw Time", "Dur (s)", "Type"], "rows": rows})

    if night_calls:
        rows = []
        for r in night_calls:
            tok = f"E{len(citations)+1}"
            citations.append({"token": tok, "case_id": case_id, "crime_number": crime_no, "file_id": str(r["file_id"]), "file_name": r["file_name"], "row_no": r["source_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None})
            rows.append([tok, f"{r['calling_norm']} → {r['called_norm']}", r["raw_ts_text"], r["duration_sec"]])
        cards.append({"card_type": "table", "title": f"Indicator: Night-Time Activity ({night_start}–{night_end} IST)", "columns": ["Cite", "Calling → Called", "Raw Time", "Dur (s)"], "rows": rows})

    if spikes:
        cards.append({"card_type": "table", "title": "Indicator: Daily Activity Spikes (z-score)", "columns": ["Date (IST)", "Calls", "Z-Score"], "rows": spikes})

    return {
        "tool": "detect_telecom_patterns",
        "classification": "INDICATOR_FOR_VERIFICATION",
        "executed_params": {"case_id": case_id, "night_start": night_start, "night_end": night_end},
        "citations": citations,
        "tool_cards": cards,
        "disclaimer": INDICATOR_DISCLAIMER,
    }


def detect_financial_patterns(
    case_id: str,
    rapid_minutes: int = 120,
    rapid_pct: int = 75,
    round_units: list[int] | None = None,
) -> dict[str, Any]:
    """FR-8.5: Rapid credit-then-debit pass-through & round-amount transfer indicators."""
    units = round_units or [5000, 10000, 50000, 100000]
    min_unit = min(units)
    citations = []
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT crime_number FROM cases WHERE id = %s", (case_id,))
            crime_no = cur.fetchone()["crime_number"]
            cur.execute(
                """
                SELECT b.source_row_no, f.id AS file_id, f.file_name, b.raw_txn_ts, b.txn_ts,
                       b.debit, b.credit, b.counterparty, b.mode, b.upi_ref_number
                FROM bank_transactions b JOIN case_files f ON f.id = b.case_file_id
                WHERE b.case_id = %s ORDER BY b.txn_ts ASC NULLS LAST, b.source_row_no ASC
                """,
                (case_id,),
            )
            txns = cur.fetchall()

    rapid_rows = []
    for i, cr in enumerate(txns):
        if not cr["credit"] or not cr["txn_ts"]:
            continue
        for dr in txns[i + 1 :]:
            if not dr["debit"] or not dr["txn_ts"]:
                continue
            delta_min = (dr["txn_ts"] - cr["txn_ts"]).total_seconds() / 60.0
            if delta_min > rapid_minutes:
                break
            pct = (dr["debit"] / cr["credit"]) * 100 if cr["credit"] > 0 else Decimal("0")
            if delta_min >= 0 and pct >= rapid_pct:
                tc = f"E{len(citations)+1}"
                citations.append({"token": tc, "case_id": case_id, "crime_number": crime_no, "file_id": str(cr["file_id"]), "file_name": cr["file_name"], "row_no": cr["source_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None})
                td = f"E{len(citations)+1}"
                citations.append({"token": td, "case_id": case_id, "crime_number": crime_no, "file_id": str(dr["file_id"]), "file_name": dr["file_name"], "row_no": dr["source_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None})
                rapid_rows.append([
                    f"{tc} → {td}", f"CR ₹{cr['credit']} ({cr['counterparty']})",
                    f"DR ₹{dr['debit']} ({dr['counterparty']})", f"{delta_min:.1f} min", f"{pct:.1f}%",
                ])

    round_rows = []
    for t in txns:
        amt = t["debit"] if t["debit"] else t["credit"]
        pol = "DEBIT" if t["debit"] else "CREDIT"
        if amt and amt >= min_unit and any(amt % u == 0 for u in units):
            tok = f"E{len(citations)+1}"
            citations.append({"token": tok, "case_id": case_id, "crime_number": crime_no, "file_id": str(t["file_id"]), "file_name": t["file_name"], "row_no": t["source_row_no"], "page_no": None, "is_ocr": False, "ocr_confidence": None})
            round_rows.append([tok, t["raw_txn_ts"], pol, f"₹{amt}", t["counterparty"], t["mode"]])

    cards = []
    if rapid_rows:
        cards.append({"card_type": "table", "title": f"Indicator: Rapid Credit→Debit (≤{rapid_minutes}m, ≥{rapid_pct}%)", "columns": ["Cites", "Credit", "Subsequent Debit", "Δ Time", "% Out"], "rows": rapid_rows})
    if round_rows:
        cards.append({"card_type": "table", "title": "Indicator: Round-Amount Transfers", "columns": ["Cite", "Raw Time", "Polarity", "Amount", "Counterparty", "Mode"], "rows": round_rows})

    return {
        "tool": "detect_financial_patterns",
        "classification": "INDICATOR_FOR_VERIFICATION",
        "executed_params": {"case_id": case_id, "rapid_minutes": rapid_minutes, "rapid_pct": rapid_pct, "round_units": units},
        "citations": citations,
        "tool_cards": cards,
        "disclaimer": INDICATOR_DISCLAIMER,
    }


def get_cross_case_links(owner_user_id: str, case_id: str) -> dict[str, Any]:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM find_cross_case_links(%s, %s, NULL)", (owner_user_id, case_id))
            rows = cur.fetchall()
    return {
        "tool": "find_cross_case_links",
        "classification": "INDICATOR_FOR_VERIFICATION",
        "executed_params": {"case_id": case_id},
        "links": rows,
        "disclaimer": "Cross-case links expose common structured entities across THIS IO's cases only; chat memory is strictly isolated (FR-2.4, FR-11.3).",
    }


def detect_investigation_gaps(case_id: str) -> dict[str, Any]:
    """FR-9.1 & FR-9.2: Suggest concrete next steps with prompting findings & source citations."""
    gaps: list[dict[str, Any]] = []
    with get_conn() as conn:
        with conn.cursor() as cur:
            # Frequent contacts missing CAF
            cur.execute(
                """
                SELECT r.called_norm AS num, COUNT(*) AS cnt, MIN(r.source_row_no) AS row_no, MIN(f.file_name) AS fname
                FROM cdr_records r JOIN case_files f ON f.id = r.case_file_id
                WHERE r.case_id = %s AND r.called_norm IS NOT NULL
                  AND NOT EXISTS (SELECT 1 FROM caf_records c WHERE c.case_id = %s AND c.phone_norm = r.called_norm)
                GROUP BY r.called_norm HAVING COUNT(*) >= 2 ORDER BY cnt DESC LIMIT 5
                """,
                (case_id, case_id),
            )
            for row in cur.fetchall():
                gaps.append({
                    "step": f"Request CAF & CDR for frequent contact {row['num']}",
                    "finding": f"Contacted {row['cnt']} times without a CAF record in this case.",
                    "source": f"{row['fname']}:row {row['row_no']}",
                })

            # Bank counterparties with high-value debits
            cur.execute(
                """
                SELECT b.counterparty, b.debit, b.source_row_no, f.file_name
                FROM bank_transactions b JOIN case_files f ON f.id = b.case_file_id
                WHERE b.case_id = %s AND b.debit >= 10000 ORDER BY b.debit DESC LIMIT 5
                """,
                (case_id,),
            )
            for b in cur.fetchall():
                gaps.append({
                    "step": f"Trace recipient bank KYC & onward statement for {b['counterparty']}",
                    "finding": f"Debit of ₹{b['debit']} sent to {b['counterparty']}.",
                    "source": f"{b['file_name']}:row {b['source_row_no']}",
                })

            # Pending OCR reviews
            cur.execute("SELECT file_name, status FROM case_files WHERE case_id = %s AND status IN ('NEEDS_OCR', 'OCR_PENDING_REVIEW')", (case_id,))
            for f in cur.fetchall():
                gaps.append({
                    "step": f"Run/review local OCR for {f['file_name']}",
                    "finding": f"File status is {f['status']}; unverified OCR fields are excluded from trusted analysis.",
                    "source": f["file_name"],
                })

    return {
        "tool": "detect_investigation_gaps",
        "classification": "INDICATOR_FOR_VERIFICATION",
        "gaps": gaps,
        "tool_cards": [{
            "card_type": "table",
            "title": "Suggested Next Investigative Steps (FR-9.1, FR-9.2)",
            "columns": ["Recommended Step", "Prompting Finding", "Source Record"],
            "rows": [[g["step"], g["finding"], g["source"]] for g in gaps],
        }] if gaps else [],
        "disclaimer": INDICATOR_DISCLAIMER,
    }


def build_case_summary(case_id: str) -> dict[str, Any]:
    """FR-9.3: Structured case evidence summary."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT crime_number, incident_date, station, district, description, status FROM cases WHERE id = %s", (case_id,))
            case = cur.fetchone()
            counts = {}
            for tbl in ("case_files", "cdr_records", "ipdr_records", "caf_records", "bank_transactions", "import_rejections", "ocr_pages", "generated_documents"):
                cur.execute(f"SELECT COUNT(*) AS cnt FROM {tbl} WHERE case_id = %s", (case_id,))
                counts[tbl] = cur.fetchone()["cnt"]
    rows = [
        {"label": "Crime Number", "value": case["crime_number"]},
        {"label": "Station / District", "value": f"{case['station']}, {case['district']}"},
        {"label": "Status", "value": case["status"]},
        {"label": "Evidence Files", "value": counts["case_files"]},
        {"label": "CDR Rows", "value": counts["cdr_records"]},
        {"label": "IPDR Rows", "value": counts["ipdr_records"]},
        {"label": "CAF Records", "value": counts["caf_records"]},
        {"label": "Bank Transactions", "value": counts["bank_transactions"]},
        {"label": "Rejected Rows (Audited)", "value": counts["import_rejections"]},
        {"label": "OCR Pages Processed", "value": counts["ocr_pages"]},
        {"label": "Generated Documents", "value": counts["generated_documents"]},
    ]
    return {
        "tool": "build_case_summary",
        "classification": "INDICATOR_FOR_VERIFICATION",
        "counts": counts,
        "tool_cards": [{"card_type": "kv_summary", "title": f"Structured Case Summary — {case['crime_number']}", "rows": rows}],
        "disclaimer": INDICATOR_DISCLAIMER,
    }


def run_bounded_workflow(
    *,
    case_id: str,
    user: dict[str, Any],
    workflow_name: str,
    params: dict[str, Any],
) -> dict[str, Any]:
    """Bounded multi-step workflows pausing in AWAITING_IO_APPROVAL (never auto-executes actions)."""
    steps: list[dict[str, Any]] = []
    draft_actions: list[dict[str, Any]] = []

    if workflow_name == "profile_suspect":
        phone = str(params.get("phone") or "").strip()
        if not phone:
            raise ValueError("phone parameter required for profile_suspect workflow.")
        steps.append(get_number_profile(case_id, phone))
        steps.append(get_call_rankings(case_id, raw_phone=phone))
        steps.append(detect_telecom_patterns(case_id))
        steps.append(detect_investigation_gaps(case_id))
        draft_actions.append({
            "action_type": "DRAFT_NOTICE_TELECOM",
            "suggested_target": normalize_phone_e164(phone),
            "requires_io_approval": True,
        })
    elif workflow_name == "trace_bank_trail":
        steps.append(detect_financial_patterns(case_id))
        steps.append(correlate_calls_and_bank(case_id, window_minutes=int(params.get("window_minutes", 60))))
        steps.append(detect_investigation_gaps(case_id))
        draft_actions.append({
            "action_type": "DRAFT_NOTICE_BANK",
            "suggested_target": params.get("account_or_upi") or "Top recipient counterparty",
            "requires_io_approval": True,
        })
    else:
        raise ValueError(f"Unsupported workflow: {workflow_name}")

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO workflow_runs
                  (case_id, owner_user_id, workflow_name, input_params_json, steps_output_json, draft_actions_json, status)
                VALUES (%s, %s, %s, %s::jsonb, %s::jsonb, %s::jsonb, 'AWAITING_IO_APPROVAL')
                RETURNING *
                """,
                (case_id, user["id"], workflow_name, json.dumps(params), json.dumps(steps, default=str), json.dumps(draft_actions)),
            )
            run_row = cur.fetchone()
            write_audit_event(event_type="WORKFLOW_RUN", user=user, case_id=case_id, details={"workflow": workflow_name, "run_id": str(run_row["id"])}, conn=conn)
    return run_row
