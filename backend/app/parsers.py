"""Read-only folder scanner, header classifier, CDR/Bank CSV parsers with TOCTOU SHA-256 re-check."""

from __future__ import annotations

import csv
import io
import json
import os
import re
from decimal import Decimal, InvalidOperation
from pathlib import Path
from typing import Any

from .config import OUTPUTS_DIR
from .db import get_conn
from .normalizers import normalize_phone_e164, parse_timestamp_to_utc, sha256_file_readonly
from .security import write_audit_event

IGNORED_FILES = {".DS_Store", "Thumbs.db", "desktop.ini"}

CDR_KEYWORDS = {"calling", "called", "a-party", "b-party", "msisdn", "imei", "imsi", "cgi", "cell id", "tower", "duration"}
BANK_KEYWORDS = {"narration", "particulars", "debit", "credit", "balance", "withdrawal", "deposit", "upi", "utr", "neft", "imps"}
IPDR_KEYWORDS = {"src_ip", "source ip", "dst_ip", "destination ip", "public ip", "nat", "session start", "source port"}
CAF_KEYWORDS = {"subscriber", "father", "spouse", "iccid", "activation date", "dob", "id type", "circle"}

_UPI_REF_RE = re.compile(r"\b(\d{10,16}|NEFT\w+|IMPS\w+|ATM\w+|UTR\w+)\b", re.I)


def _norm_header(h: str) -> str:
    return re.sub(r"\s+", " ", h.strip().lower().replace("_", " "))


def _score_record_type(sample_lines: list[str]) -> tuple[str, float, int | None, dict[str, str]]:
    """Detect header row index (handling metadata lines above CDR/Bank header) & classify record type."""
    best_idx = None
    best_type = "OTHER"
    best_score = 0

    for idx, line in enumerate(sample_lines[:40]):
        low = _norm_header(line)
        scores = {
            "CDR": sum(1 for kw in CDR_KEYWORDS if kw in low),
            "BANK_STATEMENT": sum(1 for kw in BANK_KEYWORDS if kw in low),
            "IPDR": sum(1 for kw in IPDR_KEYWORDS if kw in low),
            "CAF": sum(1 for kw in CAF_KEYWORDS if kw in low),
        }
        rtype, sc = max(scores.items(), key=lambda x: x[1])
        if sc > best_score:
            best_score = sc
            best_type = rtype
            best_idx = idx  # 0-based index

    meta: dict[str, str] = {}
    if best_idx and best_idx > 0:
        for line in sample_lines[:best_idx]:
            if ":" in line:
                k, v = line.split(":", 1)
                meta[k.strip()] = v.strip()

    conf = min(0.99, round(best_score / 5.0, 2)) if best_score >= 2 else 0.25
    if best_score < 2:
        best_type = "OTHER"
    return best_type, conf, (best_idx + 1 if best_idx is not None else None), meta


def _detect_format(path: Path) -> str:
    ext = path.suffix.lower()
    if ext == ".csv":
        return "CSV"
    if ext == ".tsv":
        return "TSV"
    if ext == ".xlsx":
        return "XLSX"
    if ext == ".xls":
        return "XLS"
    if ext == ".txt":
        return "TEXT"
    if ext in {".jpg", ".jpeg", ".png", ".tif", ".tiff", ".bmp", ".webp"}:
        return "IMAGE"
    if ext == ".pdf":
        return "PDF_SCANNED"  # Phase 4 adds pymupdf native/scanned detection
    return "UNSUPPORTED"


def scan_case_folder(case_id: str, folder_path: str, user: dict[str, Any]) -> list[dict[str, Any]]:
    root = Path(folder_path).resolve()
    if not root.exists() or not root.is_dir():
        raise FileNotFoundError("Assigned evidence folder does not exist or is inaccessible.")

    results: list[dict[str, Any]] = []
    with get_conn() as conn:
        with conn.cursor() as cur:
            for dirpath, _, filenames in os.walk(root):
                current_dir = Path(dirpath).resolve()
                # FR-12.6: Hard exclude system-managed outputs folder
                if current_dir == OUTPUTS_DIR or OUTPUTS_DIR in current_dir.parents:
                    continue

                for fname in sorted(filenames):
                    if fname in IGNORED_FILES:
                        continue
                    fpath = (current_dir / fname).resolve()
                    rel_path = str(fpath.relative_to(root))
                    fmt = _detect_format(fpath)

                    try:
                        sha_hex, size_bytes = sha256_file_readonly(fpath)
                    except OSError as exc:
                        cur.execute(
                            """
                            INSERT INTO case_files
                              (case_id, rel_path, file_name, extension, size_bytes, sha256_raw,
                               detected_format, detected_record_type, status, skip_reason)
                            VALUES (%s, %s, %s, %s, 0, %s, 'UNSUPPORTED', 'UNSUPPORTED', 'UNREADABLE', %s)
                            ON CONFLICT (case_id, rel_path) DO UPDATE SET
                              status = 'UNREADABLE', skip_reason = EXCLUDED.skip_reason, updated_at = now()
                            RETURNING *
                            """,
                            (case_id, rel_path, fname, fpath.suffix.lower(), "0" * 64, type(exc).__name__),
                        )
                        results.append(cur.fetchone())
                        continue

                    sample_lines: list[str] = []
                    if fmt in {"CSV", "TSV", "TEXT"}:
                        try:
                            with open(fpath, "r", encoding="utf-8-sig", errors="replace") as fh:
                                for _ in range(40):
                                    line = fh.readline()
                                    if not line:
                                        break
                                    sample_lines.append(line.strip())
                        except OSError:
                            pass

                    rec_type, conf, header_row_no, meta = _score_record_type(sample_lines)
                    tz_hint = "Asia/Kolkata"
                    tz_assumed = True
                    for mk, mv in meta.items():
                        if "timezone" in mk.lower() or "tz" in mk.lower():
                            if "utc" in mv.lower():
                                tz_hint = "UTC"
                                tz_assumed = False
                            elif "ist" in mv.lower() or "kolkata" in mv.lower():
                                tz_hint = "Asia/Kolkata"
                                tz_assumed = False

                    if fmt == "UNSUPPORTED":
                        fstatus, skip_reason = "UNSUPPORTED", f"Unsupported extension: {fpath.suffix.lower() or 'none'}"
                    elif fmt in {"IMAGE", "PDF_SCANNED"}:
                        fstatus, skip_reason = "NEEDS_OCR", None
                    else:
                        fstatus, skip_reason = "READY", None

                    cur.execute("SELECT id, sha256_raw FROM case_files WHERE case_id = %s AND rel_path = %s", (case_id, rel_path))
                    existing = cur.fetchone()
                    if existing and existing["sha256_raw"] != sha_hex:
                        fstatus = "TAMPER_WARNING"
                        write_audit_event(
                            event_type="FILE_INTEGRITY_MISMATCH",
                            user=user,
                            case_id=case_id,
                            source_file_ref=f"{fname} (expected={existing['sha256_raw'][:12]}..., got={sha_hex[:12]}...)",
                            details={"phase": "rescan"},
                            conn=conn,
                        )

                    cur.execute(
                        """
                        INSERT INTO case_files
                          (case_id, rel_path, file_name, extension, size_bytes, sha256_raw,
                           last_verified_sha256, last_verified_at, detected_format, detected_record_type,
                           detection_confidence, header_row_no, source_metadata_json,
                           source_timezone, tz_assumed_flag, status, skip_reason)
                        VALUES
                          (%s, %s, %s, %s, %s, %s, %s, now(), %s::file_format, %s::record_type,
                           %s, %s, %s::jsonb, %s, %s, %s::file_status, %s)
                        ON CONFLICT (case_id, rel_path) DO UPDATE SET
                          size_bytes = EXCLUDED.size_bytes,
                          last_verified_sha256 = EXCLUDED.last_verified_sha256,
                          last_verified_at = now(),
                          detected_format = EXCLUDED.detected_format,
                          detected_record_type = EXCLUDED.detected_record_type,
                          detection_confidence = EXCLUDED.detection_confidence,
                          header_row_no = EXCLUDED.header_row_no,
                          source_metadata_json = EXCLUDED.source_metadata_json,
                          status = CASE WHEN EXCLUDED.status = 'TAMPER_WARNING' THEN 'TAMPER_WARNING'::file_status
                                        WHEN case_files.status IN ('PARSED', 'PARTIAL_ERROR') THEN case_files.status
                                        ELSE EXCLUDED.status END,
                          skip_reason = EXCLUDED.skip_reason,
                          updated_at = now()
                        RETURNING *
                        """,
                        (
                            case_id, rel_path, fname, fpath.suffix.lower(), size_bytes, sha_hex, sha_hex,
                            fmt, rec_type, conf, header_row_no, json.dumps(meta),
                            tz_hint, tz_assumed, fstatus, skip_reason,
                        ),
                    )
                    results.append(cur.fetchone())

            cur.execute("UPDATE cases SET last_activity_at = now(), updated_at = now() WHERE id = %s", (case_id,))
            write_audit_event(
                event_type="FILE_SCAN",
                user=user,
                case_id=case_id,
                details={"files_found": len(results)},
                conn=conn,
            )
    return results


def _find_col(headers: list[str], candidates: tuple[str, ...]) -> int | None:
    normed = [_norm_header(h) for h in headers]
    for cand in candidates:
        for idx, h in enumerate(normed):
            if cand in h:
                return idx
    return None


def _parse_decimal(val: str | None) -> Decimal | None:
    if not val:
        return None
    cleaned = re.sub(r"[₹,\s]", "", val.strip())
    if not cleaned or cleaned in {"-", "NA", "N/A"}:
        return None
    try:
        return Decimal(cleaned)
    except InvalidOperation:
        return None


def parse_selected_files(
    case_id: str,
    evidence_folder_path: str,
    file_ids: list[str],
    user: dict[str, Any],
    source_timezones: dict[str, str] | None = None,
) -> list[dict[str, Any]]:
    summaries: list[dict[str, Any]] = []
    root = Path(evidence_folder_path).resolve()

    with get_conn() as conn:
        with conn.cursor() as cur:
            for fid in file_ids:
                cur.execute("SELECT * FROM case_files WHERE id = %s AND case_id = %s", (fid, case_id))
                cf = cur.fetchone()
                if not cf:
                    continue

                fpath = (root / cf["rel_path"]).resolve()
                fname = cf["file_name"]
                src_tz = (source_timezones or {}).get(fid) or cf["source_timezone"] or "Asia/Kolkata"
                tz_assumed = False if (source_timezones and fid in source_timezones) else cf["tz_assumed_flag"]

                # TOCTOU Defense: re-verify raw bytes SHA-256 at parse time!
                try:
                    current_sha, _ = sha256_file_readonly(fpath)
                except OSError as exc:
                    cur.execute(
                        "UPDATE case_files SET status = 'UNREADABLE', skip_reason = %s, updated_at = now() WHERE id = %s",
                        (type(exc).__name__, fid),
                    )
                    summaries.append({"file_id": fid, "file_name": fname, "status": "UNREADABLE", "error": type(exc).__name__})
                    continue

                if current_sha != cf["sha256_raw"]:
                    cur.execute(
                        """
                        UPDATE case_files
                           SET status = 'TAMPER_WARNING', last_verified_sha256 = %s,
                               last_verified_at = now(), hash_verified_at_parse = FALSE, updated_at = now()
                         WHERE id = %s
                        """,
                        (current_sha, fid),
                    )
                    write_audit_event(
                        event_type="FILE_INTEGRITY_MISMATCH",
                        user=user,
                        case_id=case_id,
                        source_file_ref=f"{fname} (expected={cf['sha256_raw'][:12]}..., got={current_sha[:12]}...)",
                        details={"phase": "parse"},
                        conn=conn,
                    )
                    summaries.append({
                        "file_id": fid, "file_name": fname, "status": "TAMPER_WARNING",
                        "error": "Raw SHA-256 changed since initial scan; parsing aborted.",
                    })
                    continue

                rec_type = cf["effective_record_type"]
                if cf["detected_format"] != "CSV" or rec_type not in {"CDR", "BANK_STATEMENT"}:
                    summaries.append({
                        "file_id": fid, "file_name": fname, "status": "SKIPPED",
                        "error": f"Phase 1 vertical slice parses CDR/Bank CSV only (got {cf['detected_format']}/{rec_type}).",
                    })
                    continue

                write_audit_event(
                    event_type="PARSE_START",
                    user=user,
                    case_id=case_id,
                    source_file_ref=f"{fname} sha256:{current_sha}",
                    details={"record_type": rec_type, "source_timezone": src_tz},
                    conn=conn,
                )

                # Idempotent re-parse for clean vertical slice
                if rec_type == "CDR":
                    cur.execute("DELETE FROM cdr_records WHERE case_file_id = %s", (fid,))
                elif rec_type == "BANK_STATEMENT":
                    cur.execute("DELETE FROM bank_transactions WHERE case_file_id = %s", (fid,))
                cur.execute("DELETE FROM import_rejections WHERE case_file_id = %s", (fid,))

                raw_text = fpath.read_text(encoding="utf-8-sig", errors="replace")
                reader = list(csv.reader(io.StringIO(raw_text)))
                header_line_1idx = cf["header_row_no"] or 1
                header_idx = header_line_1idx - 1
                if header_idx >= len(reader):
                    summaries.append({"file_id": fid, "file_name": fname, "status": "FAILED", "error": "Header row out of range"})
                    continue

                headers = reader[header_idx]
                rows_read = rows_accepted = rows_rejected = 0
                warnings: list[str] = []
                if tz_assumed:
                    warnings.append(f"Source timezone assumed as {src_tz}; verify with operator export.")

                if rec_type == "CDR":
                    c_calling = _find_col(headers, ("calling", "a-party", "a party"))
                    c_called = _find_col(headers, ("called", "b-party", "b party"))
                    c_dt = _find_col(headers, ("date time", "datetime", "date/time", "call date", "date"))
                    c_dur = _find_col(headers, ("duration", "dur"))
                    c_type = _find_col(headers, ("call type", "type"))
                    c_imei = _find_col(headers, ("imei",))
                    c_imsi = _find_col(headers, ("imsi",))
                    c_cell = _find_col(headers, ("cell id", "cgi", "cell"))
                    c_tower = _find_col(headers, ("tower", "location", "address"))

                    for offset, row in enumerate(reader[header_idx + 1 :], start=1):
                        if not any(cell.strip() for cell in row):
                            continue
                        src_row_no = header_line_1idx + offset
                        rows_read += 1

                        def _get(idx: int | None) -> str | None:
                            return row[idx].strip() if idx is not None and idx < len(row) else None

                        raw_calling = _get(c_calling)
                        raw_called = _get(c_called)
                        raw_ts = _get(c_dt)
                        raw_dur = _get(c_dur)
                        norm_calling = normalize_phone_e164(raw_calling)
                        norm_called = normalize_phone_e164(raw_called)
                        utc_ts = parse_timestamp_to_utc(raw_ts, src_tz)

                        reasons: list[str] = []
                        if not norm_calling and not norm_called:
                            reasons.append("Missing valid calling/called phone number")
                        elif raw_calling and not norm_calling:
                            reasons.append("Invalid calling number format")
                        if not utc_ts:
                            reasons.append("Unparseable date/time")
                        dur_sec: int | None = None
                        if raw_dur:
                            try:
                                dur_sec = int(float(raw_dur))
                                if dur_sec < 0:
                                    reasons.append("Negative duration")
                            except ValueError:
                                reasons.append("Non-numeric duration")

                        if reasons:
                            rows_rejected += 1
                            cur.execute(
                                """
                                INSERT INTO import_rejections (case_id, case_file_id, source_row_no, raw_content, rejection_reason)
                                VALUES (%s, %s, %s, %s, %s)
                                """,
                                (case_id, fid, src_row_no, ",".join(row), "; ".join(reasons)),
                            )
                            continue

                        ctype = _get(c_type) or ""
                        is_fwd = "forward" in ctype.lower() or "cf" == ctype.lower()
                        raw_obj = {headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers))}
                        cur.execute(
                            """
                            INSERT INTO cdr_records
                              (case_id, case_file_id, source_row_no, calling_number, calling_norm,
                               called_number, called_norm, raw_ts_text, call_ts, duration_sec,
                               call_type, is_forwarded, imei, imsi, cell_id, tower_location, raw_row_json)
                            VALUES
                              (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                            """,
                            (
                                case_id, fid, src_row_no, raw_calling, norm_calling,
                                raw_called, norm_called, raw_ts, utc_ts, dur_sec,
                                ctype or None, is_fwd, _get(c_imei), _get(c_imsi),
                                _get(c_cell), _get(c_tower), json.dumps(raw_obj),
                            ),
                        )
                        rows_accepted += 1

                else:  # BANK_STATEMENT
                    c_acct = _find_col(headers, ("account", "acct"))
                    c_dt = _find_col(headers, ("txn datetime", "date time", "txn date", "date"))
                    c_narr = _find_col(headers, ("narration", "particulars", "description"))
                    c_dr = _find_col(headers, ("debit", "withdrawal"))
                    c_cr = _find_col(headers, ("credit", "deposit"))
                    c_bal = _find_col(headers, ("balance",))
                    c_mode = _find_col(headers, ("mode", "channel"))
                    c_cp = _find_col(headers, ("counterparty", "party", "beneficiary"))
                    c_ref = _find_col(headers, ("upi", "ref", "utr"))

                    prev_balance: Decimal | None = None
                    for offset, row in enumerate(reader[header_idx + 1 :], start=1):
                        if not any(cell.strip() for cell in row):
                            continue
                        src_row_no = header_line_1idx + offset
                        rows_read += 1

                        def _get(idx: int | None) -> str | None:
                            return row[idx].strip() if idx is not None and idx < len(row) else None

                        raw_ts = _get(c_dt)
                        utc_ts = parse_timestamp_to_utc(raw_ts, src_tz)
                        dr = _parse_decimal(_get(c_dr))
                        cr = _parse_decimal(_get(c_cr))
                        bal = _parse_decimal(_get(c_bal))
                        narr = _get(c_narr) or ""

                        if not utc_ts:
                            rows_rejected += 1
                            cur.execute(
                                """
                                INSERT INTO import_rejections (case_id, case_file_id, source_row_no, raw_content, rejection_reason)
                                VALUES (%s, %s, %s, %s, %s)
                                """,
                                (case_id, fid, src_row_no, ",".join(row), "Unparseable transaction date/time"),
                            )
                            continue

                        if prev_balance is not None and bal is not None:
                            expected = prev_balance - (dr or Decimal("0")) + (cr or Decimal("0"))
                            if abs(expected - bal) > Decimal("0.05"):
                                warnings.append(f"Row {src_row_no}: balance continuity delta (expected {expected}, got {bal})")
                        if bal is not None:
                            prev_balance = bal

                        upi_ref = _get(c_ref)
                        if not upi_ref and narr:
                            m = _UPI_REF_RE.search(narr)
                            upi_ref = m.group(1) if m else None

                        raw_acct = _get(c_acct)
                        acct_norm = re.sub(r"\s+", "", raw_acct).upper() if raw_acct else None
                        raw_obj = {headers[i]: (row[i] if i < len(row) else "") for i in range(len(headers))}
                        cur.execute(
                            """
                            INSERT INTO bank_transactions
                              (case_id, case_file_id, source_row_no, bank_profile, account_number, account_norm,
                               txn_date, raw_txn_ts, txn_ts, narration, debit, credit, balance, mode,
                               counterparty, upi_ref_number, raw_row_json)
                            VALUES
                              (%s, %s, %s, 'GENERIC_CSV', %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s::jsonb)
                            """,
                            (
                                case_id, fid, src_row_no, raw_acct, acct_norm,
                                utc_ts.date(), raw_ts, utc_ts, narr, dr, cr, bal,
                                _get(c_mode), _get(c_cp), upi_ref, json.dumps(raw_obj),
                            ),
                        )
                        rows_accepted += 1

                final_status = "PARSED" if rows_rejected == 0 else "PARTIAL_ERROR"
                cur.execute(
                    """
                    UPDATE case_files
                       SET status = %s::file_status,
                           hash_verified_at_parse = TRUE,
                           last_verified_sha256 = %s,
                           last_verified_at = now(),
                           source_timezone = %s,
                           tz_assumed_flag = %s,
                           rows_read = %s,
                           rows_accepted = %s,
                           rows_rejected = %s,
                           warnings_json = %s::jsonb,
                           parsed_at = now(),
                           updated_at = now()
                     WHERE id = %s
                    """,
                    (
                        final_status, current_sha, src_tz, tz_assumed,
                        rows_read, rows_accepted, rows_rejected, json.dumps(warnings), fid,
                    ),
                )
                write_audit_event(
                    event_type="PARSE_COMPLETE",
                    user=user,
                    case_id=case_id,
                    source_file_ref=f"{fname} sha256:{current_sha}",
                    details={"read": rows_read, "accepted": rows_accepted, "rejected": rows_rejected},
                    conn=conn,
                )
                summaries.append({
                    "file_id": fid,
                    "file_name": fname,
                    "record_type": rec_type,
                    "status": final_status,
                    "hash_verified_at_parse": True,
                    "source_timezone": src_tz,
                    "rows_read": rows_read,
                    "rows_accepted": rows_accepted,
                    "rows_rejected": rows_rejected,
                    "warnings": warnings,
                })

            cur.execute("UPDATE cases SET last_activity_at = now(), updated_at = now() WHERE id = %s", (case_id,))
    return summaries
