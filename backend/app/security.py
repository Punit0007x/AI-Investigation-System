"""Authentication, backend-enforced RBAC, app-only lock (423), and append-only audit logger."""

from __future__ import annotations

import hashlib
import json
import secrets
import socket
from datetime import datetime, timezone
from typing import Any

import bcrypt
from fastapi import Depends, Header, HTTPException, status

from .config import HANDSHAKE_SECRET, MODEL_VERSION_FALLBACK, REQUIRE_HANDSHAKE
from .db import get_conn

COMPUTER_NAME = socket.gethostname()


def hash_password(plain: str) -> str:
    return bcrypt.hashpw(plain.encode("utf-8"), bcrypt.gensalt(rounds=12)).decode("utf-8")


def verify_password(plain: str, stored_hash: str) -> bool:
    try:
        return bcrypt.checkpw(plain.encode("utf-8"), stored_hash.encode("utf-8"))
    except ValueError:
        return False


def hash_token(token: str) -> str:
    return hashlib.sha256(token.encode("utf-8")).hexdigest()


def create_session(user_id: str) -> str:
    raw_token = secrets.token_urlsafe(32)
    t_hash = hash_token(raw_token)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                INSERT INTO auth_sessions (user_id, token_hash, state, computer_name)
                VALUES (%s, %s, 'ACTIVE', %s)
                """,
                (user_id, t_hash, COMPUTER_NAME),
            )
    return raw_token


def write_audit_event(
    *,
    event_type: str,
    user: dict[str, Any] | None = None,
    username_fallback: str = "system",
    role_fallback: str = "SYSTEM",
    case_id: str | None = None,
    source_file_ref: str | None = None,
    model_version: str | None = None,
    details: dict[str, Any] | None = None,
    conn: Any | None = None,
) -> None:
    user_id = user["id"] if user else None
    username = user["username"] if user else username_fallback
    role = user["role"] if user else role_fallback
    payload_details = json.dumps(details or {})

    def _insert(c: Any) -> None:
        with c.cursor() as cur:
            cur.execute(
                """
                INSERT INTO audit_log
                  (user_id, username_snapshot, role_snapshot, computer_name, event_type,
                   case_id, source_file_ref, model_version, details_json, prev_entry_hash, entry_hash)
                VALUES
                  (%s, %s, %s, %s, %s::audit_event_type, %s, %s, %s, %s::jsonb, %s, %s)
                """,
                (
                    user_id,
                    username,
                    role,
                    COMPUTER_NAME,
                    event_type,
                    case_id,
                    source_file_ref,
                    model_version,
                    payload_details,
                    "0" * 64,  # overwritten by trg_audit_log_hash_chain
                    "0" * 64,
                ),
            )

    if conn is not None:
        _insert(conn)
    else:
        with get_conn() as c:
            _insert(c)


def _check_handshake(x_app_handshake: str | None) -> None:
    if REQUIRE_HANDSHAKE and not (
        x_app_handshake and secrets.compare_digest(x_app_handshake, HANDSHAKE_SECRET)
    ):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid daemon handshake")


def get_current_session(
    authorization: str | None = Header(default=None),
    x_app_handshake: str | None = Header(default=None),
) -> dict[str, Any]:
    _check_handshake(x_app_handshake)
    if not authorization or not authorization.lower().startswith("bearer "):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Missing bearer token")
    raw_token = authorization.split(" ", 1)[1].strip()
    t_hash = hash_token(raw_token)
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute(
                """
                SELECT s.id AS session_id, s.state, s.last_activity_at,
                       u.id, u.username, u.display_name, u.role, u.preferred_lang, u.lock_timeout_min, u.is_active
                FROM auth_sessions s
                JOIN users u ON u.id = s.user_id
                WHERE s.token_hash = %s AND s.ended_at IS NULL
                """,
                (t_hash,),
            )
            row = cur.fetchone()
            if not row or not row["is_active"]:
                raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="Invalid or expired session")

            # Enforce configurable app-only inactivity timeout (FR-1.4)
            now = datetime.now(timezone.utc)
            idle_sec = (now - row["last_activity_at"]).total_seconds()
            if row["state"] == "ACTIVE" and idle_sec > row["lock_timeout_min"] * 60:
                cur.execute(
                    "UPDATE auth_sessions SET state = 'LOCKED', locked_at = now() WHERE id = %s",
                    (row["session_id"],),
                )
                row["state"] = "LOCKED"
                write_audit_event(event_type="SESSION_LOCK", user=row, details={"reason": "idle_timeout"}, conn=conn)
            elif row["state"] == "ACTIVE":
                cur.execute("UPDATE auth_sessions SET last_activity_at = now() WHERE id = %s", (row["session_id"],))

    return row


def require_active_any(session: dict[str, Any] = Depends(get_current_session)) -> dict[str, Any]:
    if session["state"] == "LOCKED":
        raise HTTPException(
            status_code=status.HTTP_423_LOCKED,
            detail="Application is locked due to inactivity (FR-1.4). Call /auth/unlock.",
        )
    return session


def require_io(session: dict[str, Any] = Depends(require_active_any)) -> dict[str, Any]:
    if session["role"] != "IO":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Investigating Officer (IO) role required (FR-1.3).",
        )
    return session


def require_admin(session: dict[str, Any] = Depends(require_active_any)) -> dict[str, Any]:
    if session["role"] != "ADMIN":
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail="Administrator role required (FR-1.3).",
        )
    return session


def get_active_model_version() -> str:
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT name, version FROM model_releases WHERE is_active = TRUE LIMIT 1")
            row = cur.fetchone()
            if row:
                return f"{row['name']}:{row['version']}"
    return MODEL_VERSION_FALLBACK
