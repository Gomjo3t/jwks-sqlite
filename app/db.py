from __future__ import annotations
import os
import sqlite3
from contextlib import contextmanager
from typing import Iterable, Optional, Tuple

DEFAULT_DB_PATH = os.getenv("DB_PATH", "totally_not_my_privateKeys.db")

SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,
    exp INTEGER NOT NULL
);
"""

@contextmanager
def get_conn(path: Optional[str] = None):
    db_path = path or DEFAULT_DB_PATH
    conn = sqlite3.connect(db_path, detect_types=sqlite3.PARSE_DECLTYPES)
    try:
        conn.execute("PRAGMA journal_mode=WAL;")
        conn.execute("PRAGMA foreign_keys=ON;")
        yield conn
    finally:
        conn.close()

def init_db(path: Optional[str] = None) -> None:
    with get_conn(path) as conn:
        conn.execute(SCHEMA_SQL)
        conn.commit()

def insert_key(pem_private_key: str, exp_unix: int, path: Optional[str] = None) -> int:
    with get_conn(path) as conn:
        cur = conn.execute(
            "INSERT INTO keys(key, exp) VALUES(?, ?)",
            (pem_private_key, int(exp_unix)),
        )
        conn.commit()
        return int(cur.lastrowid)

def fetch_one_key(expired: bool, path: Optional[str] = None) -> Optional[Tuple[int, str, int]]:
    now = int(__import__("time").time())
    with get_conn(path) as conn:
        if expired:
            row = conn.execute(
                "SELECT kid, key, exp FROM keys WHERE exp <= ? ORDER BY kid DESC LIMIT 1",
                (now,),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid DESC LIMIT 1",
                (now,),
            ).fetchone()
        return tuple(row) if row else None

def fetch_valid_keys(path: Optional[str] = None) -> Iterable[Tuple[int, str, int]]:
    now = int(__import__("time").time())
    with get_conn(path) as conn:
        rows = conn.execute(
            "SELECT kid, key, exp FROM keys WHERE exp > ? ORDER BY kid ASC",
            (now,),
        ).fetchall()
        for r in rows:
            yield int(r[0]), str(r[1]), int(r[2])
