from __future__ import annotations
import os
import sqlite3
from contextlib import contextmanager
from typing import Iterable, Optional, Tuple

from . import crypto

DEFAULT_DB_PATH = os.getenv("DB_PATH", "totally_not_my_privateKeys.db")

# NOTE: multiple tables → use executescript in init_db
SCHEMA_SQL = """
CREATE TABLE IF NOT EXISTS keys(
    kid INTEGER PRIMARY KEY AUTOINCREMENT,
    key BLOB NOT NULL,
    iv  BLOB NOT NULL,
    exp INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS users(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    username TEXT NOT NULL UNIQUE,
    password_hash TEXT NOT NULL,
    email TEXT UNIQUE,
    date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    last_login TIMESTAMP
);

CREATE TABLE IF NOT EXISTS auth_logs(
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    request_ip TEXT NOT NULL,
    request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    user_id INTEGER,
    FOREIGN KEY(user_id) REFERENCES users(id)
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
        conn.executescript(SCHEMA_SQL)
        conn.commit()


# ============== KEYS (AES-encrypted private keys) ==============

def insert_key(pem_private_key: str, exp_unix: int, path: Optional[str] = None) -> int:
    ciphertext, iv = crypto.encrypt_private_key(pem_private_key)
    with get_conn(path) as conn:
        cur = conn.execute(
            "INSERT INTO keys(key, iv, exp) VALUES(?, ?, ?)",
            (ciphertext, iv, int(exp_unix)),
        )
        conn.commit()
        return int(cur.lastrowid)


def fetch_one_key(
    expired: bool,
    path: Optional[str] = None
) -> Optional[Tuple[int, str, int]]:
    """
    Returns (kid, decrypted_pem, exp) for either expired or valid key.
    """
    now = int(__import__("time").time())
    with get_conn(path) as conn:
        if expired:
            row = conn.execute(
                "SELECT kid, key, iv, exp FROM keys "
                "WHERE exp <= ? ORDER BY kid DESC LIMIT 1",
                (now,),
            ).fetchone()
        else:
            row = conn.execute(
                "SELECT kid, key, iv, exp FROM keys "
                "WHERE exp > ? ORDER BY kid DESC LIMIT 1",
                (now,),
            ).fetchone()

    if not row:
        return None

    kid, key_blob, iv_blob, exp = row
    pem = crypto.decrypt_private_key(key_blob, iv_blob)
    return int(kid), pem, int(exp)


def fetch_valid_keys(path: Optional[str] = None) -> Iterable[Tuple[int, str, int]]:
    """
    Yields (kid, decrypted_pem, exp) for all non-expired keys.
    """
    now = int(__import__("time").time())
    with get_conn(path) as conn:
        rows = conn.execute(
            "SELECT kid, key, iv, exp FROM keys "
            "WHERE exp > ? ORDER BY kid ASC",
            (now,),
        ).fetchall()

    for kid, key_blob, iv_blob, exp in rows:
        pem = crypto.decrypt_private_key(key_blob, iv_blob)
        yield int(kid), pem, int(exp)


# ============== USERS ==============

def insert_user(
    username: str,
    password_hash: str,
    email: Optional[str] = None,
    path: Optional[str] = None,
) -> int:
    with get_conn(path) as conn:
        cur = conn.execute(
            "INSERT INTO users(username, password_hash, email) "
            "VALUES(?, ?, ?)",
            (username, password_hash, email),
        )
        conn.commit()
        return int(cur.lastrowid)


def get_user_by_username(
    username: str,
    path: Optional[str] = None
) -> Optional[Tuple[int, str, str]]:
    """
    Returns (id, username, password_hash) or None.
    """
    with get_conn(path) as conn:
        row = conn.execute(
            "SELECT id, username, password_hash FROM users WHERE username = ?",
            (username,),
        ).fetchone()
    return tuple(row) if row else None


def update_last_login(user_id: int, path: Optional[str] = None) -> None:
    with get_conn(path) as conn:
        conn.execute(
            "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
            (user_id,),
        )
        conn.commit()


# ============== AUTH LOGS ==============

def insert_auth_log(
    user_id: int,
    request_ip: str,
    path: Optional[str] = None,
) -> None:
    with get_conn(path) as conn:
        conn.execute(
            "INSERT INTO auth_logs(request_ip, user_id) VALUES(?, ?)",
            (request_ip, user_id),
        )
        conn.commit()
