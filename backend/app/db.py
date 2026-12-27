"""PostgreSQL connection & idempotent schema/seed bootstrap."""

from __future__ import annotations

from contextlib import contextmanager
from typing import Iterator

import bcrypt
import psycopg
from psycopg.rows import dict_row

from .config import DATABASE_URL, SCHEMA_SQL_PATH


@contextmanager
def get_conn() -> Iterator[psycopg.Connection]:
    conn = psycopg.connect(DATABASE_URL, row_factory=dict_row, autocommit=False)
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise
    finally:
        conn.close()


def ensure_schema_and_seed() -> None:
    """Apply docs/database/schema.sql if `users` table is missing, then seed dev accounts."""
    with get_conn() as conn:
        with conn.cursor() as cur:
            cur.execute("SELECT to_regclass('public.users') AS tbl")
            exists = cur.fetchone()["tbl"] is not None
            if not exists:
                sql = SCHEMA_SQL_PATH.read_text(encoding="utf-8")
                cur.execute(sql)

            # Seed initial IO and Admin accounts for local dev if empty
            cur.execute("SELECT COUNT(*) AS cnt FROM users")
            if cur.fetchone()["cnt"] == 0:
                io_hash = bcrypt.hashpw(b"Officer@2026!", bcrypt.gensalt(rounds=12)).decode()
                adm_hash = bcrypt.hashpw(b"Admin@2026!", bcrypt.gensalt(rounds=12)).decode()
                cur.execute(
                    """
                    INSERT INTO users (username, display_name, password_hash, role, preferred_lang, lock_timeout_min)
                    VALUES
                      ('io_officer', 'Inspector K. Aravind (IO)', %s, 'IO', 'en', 30),
                      ('admin_user', 'System Administrator', %s, 'ADMIN', 'en', 30)
                    """,
                    (io_hash, adm_hash),
                )
