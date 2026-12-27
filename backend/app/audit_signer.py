"""External Ed25519 audit chain-head signer & CSV/JSONL exporter (Rev 2, FR-13.2-13.3)."""

from __future__ import annotations

import base64
import csv
import hashlib
import io
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .config import DATA_ROOT
from .db import get_conn
from .keystore import ENC_KEY_PATH, LEGACY_KEY_PATH, load_or_create_signing_key, load_public_key
from .security import write_audit_event

KEY_DIR = DATA_ROOT / "keystore"
EXPORTS_DIR = DATA_ROOT / "exports"


def sign_audit_chain_head(admin_user: dict[str, Any]) -> dict[str, Any]:
    """Sign current audit_log chain head with external Ed25519 key into audit_chain_checkpoints."""
    priv, key_id = load_or_create_signing_key()
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT id, entry_hash FROM audit_log ORDER BY id DESC LIMIT 1")
            head = cur.fetchone()
            if not head:
                raise ValueError("Audit log is empty; nothing to sign.")
            cur.execute("SELECT COUNT(*) AS cnt FROM audit_log")
            cnt = cur.fetchone()["cnt"]
            signed_at = datetime.now(timezone.utc)
            payload_obj = {
                "last_audit_id": head["id"],
                "last_entry_hash": head["entry_hash"],
                "entry_count": cnt,
                "signed_at": signed_at.isoformat(),
                "signing_key_id": key_id,
            }
            canonical = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
            sig_b64 = base64.b64encode(priv.sign(canonical)).decode("ascii")

            cur.execute(
                """
                INSERT INTO audit_chain_checkpoints
                  (signed_at, last_audit_id, last_entry_hash, entry_count, signing_key_id, ed25519_signature)
                VALUES (%s, %s, %s, %s, %s, %s)
                RETURNING *
                """,
                (signed_at, head["id"], head["entry_hash"], cnt, key_id, sig_b64),
            )
            ckpt = cur.fetchone()
            write_audit_event(
                event_type="AUDIT_CHECKPOINT_SIGNED",
                user=admin_user,
                details={"checkpoint_id": ckpt["id"], "last_audit_id": head["id"], "signing_key_id": key_id},
                conn=conn,
            )

    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    receipt_path = EXPORTS_DIR / f"audit_anchor_ckpt_{ckpt['id']}.json"
    receipt_path.write_text(json.dumps({**payload_obj, "ed25519_signature": sig_b64}, indent=2), encoding="utf-8")
    return {
        "checkpoint": ckpt,
        "anchor_receipt_path": str(receipt_path),
        "anchor_payload": {**payload_obj, "ed25519_signature": sig_b64},
    }


def verify_chain_and_checkpoints() -> dict[str, Any]:
    """Verify internal SHA-256 chain AND every Ed25519-signed chain-head checkpoint."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM verify_audit_log_chain()")
            chain = cur.fetchone()
            cur.execute("SELECT * FROM audit_chain_checkpoints ORDER BY id ASC")
            checkpoints = cur.fetchall()
            ckpt_errors: list[dict[str, Any]] = []

            if checkpoints and (ENC_KEY_PATH.exists() or LEGACY_KEY_PATH.exists()):
                pub = load_public_key()
                if pub is None:
                    ckpt_errors.append({"checkpoint_id": None, "error": "verification_public_key_missing"})
                for ck in checkpoints:
                    cur.execute("SELECT entry_hash FROM audit_log WHERE id = %s", (ck["last_audit_id"],))
                    row = cur.fetchone()
                    if not row or row["entry_hash"] != ck["last_entry_hash"]:
                        ckpt_errors.append({"checkpoint_id": ck["id"], "error": "head_hash_mismatch_in_audit_log"})
                        continue
                    payload_obj = {
                        "last_audit_id": ck["last_audit_id"],
                        "last_entry_hash": ck["last_entry_hash"],
                        "entry_count": ck["entry_count"],
                        "signed_at": ck["signed_at"].astimezone(timezone.utc).isoformat(),
                        "signing_key_id": ck["signing_key_id"],
                    }
                    canonical = json.dumps(payload_obj, sort_keys=True, separators=(",", ":")).encode("utf-8")
                    try:
                        pub.verify(base64.b64decode(ck["ed25519_signature"]), canonical)
                    except Exception:
                        ckpt_errors.append({"checkpoint_id": ck["id"], "error": "invalid_ed25519_signature"})

    return {
        "is_valid": bool(chain["is_valid"]) and not ckpt_errors,
        "entries_checked": chain["entries_checked"],
        "first_broken_id": chain["first_broken_id"],
        "reason": chain["reason"],
        "checkpoints_checked": len(checkpoints),
        "checkpoint_errors": ckpt_errors,
    }


def export_audit_log(admin_user: dict[str, Any], fmt: str = "CSV") -> tuple[Path, str]:
    """Export append-only audit log to CSV or JSONL with SHA-256 digest (FR-13.3)."""
    EXPORTS_DIR.mkdir(parents=True, exist_ok=True)
    ts_tag = datetime.now(timezone.utc).strftime("%Y%m%d_%H%M%S")
    ext = "csv" if fmt.upper() == "CSV" else "jsonl"
    out_path = EXPORTS_DIR / f"audit_export_{ts_tag}.{ext}"

    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT * FROM audit_log ORDER BY id ASC")
            rows = cur.fetchall()

            if ext == "csv":
                buf = io.StringIO()
                cols = [
                    "id", "event_time", "username_snapshot", "role_snapshot",
                    "computer_name", "event_type", "case_id", "source_file_ref",
                    "model_version", "details_json", "prev_entry_hash", "entry_hash",
                ]
                writer = csv.DictWriter(buf, fieldnames=cols)
                writer.writeheader()
                for r in rows:
                    writer.writerow({k: (json.dumps(r[k]) if k == "details_json" else str(r[k] or "")) for k in cols})
                content = buf.getvalue().encode("utf-8")
            else:
                lines = []
                for r in rows:
                    lines.append(json.dumps({k: (str(v) if v is not None else None) for k, v in r.items()}))
                content = ("\n".join(lines) + "\n").encode("utf-8")

            out_path.write_bytes(content)
            sha_hex = hashlib.sha256(content).hexdigest()
            write_audit_event(
                event_type="AUDIT_EXPORT",
                user=admin_user,
                source_file_ref=f"{out_path.name} sha256:{sha_hex}",
                details={"format": fmt.upper(), "rows": len(rows)},
                conn=conn,
            )
    return out_path, sha_hex
