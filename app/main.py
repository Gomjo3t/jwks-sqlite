from __future__ import annotations
import os
import time
import sqlite3
from collections import defaultdict, deque
from typing import Optional, Deque, Dict

from fastapi import FastAPI, Depends, HTTPException, Query, Body, Request, status
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel
from uuid import uuid4
import jwt
from argon2 import PasswordHasher
from argon2.exceptions import VerifyMismatchError

from . import db
from . import crypto

app = FastAPI(title="JWKS (SQLite) – SQLi-Safe")
security = HTTPBasic(auto_error=False)

JWT_ALG = "RS256"
DB_PATH = os.getenv("DB_PATH", db.DEFAULT_DB_PATH)

ph = PasswordHasher()  # you can customize time_cost/memory_cost/etc. here


# ============== Rate limiter (optional) ==============

RATE_LIMIT = 10          # requests
WINDOW_SECONDS = 1.0     # per IP, per second

_request_buckets: Dict[str, Deque[float]] = defaultdict(deque)


def _check_rate_limit(ip: str) -> bool:
    now = time.time()
    dq = _request_buckets[ip]

    # Drop timestamps older than 1 second
    while dq and dq[0] <= now - WINDOW_SECONDS:
        dq.popleft()

    if len(dq) >= RATE_LIMIT:
        return False

    dq.append(now)
    return True


# ============== Models ==============

class LoginModel(BaseModel):
    username: str
    password: str


class RegisterModel(BaseModel):
    username: str
    email: Optional[str] = None


# ============== Startup ==============

@app.on_event("startup")
def on_startup():
    db.init_db(DB_PATH)
    missing_expired = db.fetch_one_key(expired=True, path=DB_PATH) is None
    missing_valid = db.fetch_one_key(expired=False, path=DB_PATH) is None

    # Create at least one expired and one valid key
    if missing_expired:
        priv = crypto.generate_rsa_private_key()
        pem = crypto.private_key_to_pem_pkcs1(priv)
        exp = crypto.now_s() - 60
        db.insert_key(pem, exp, path=DB_PATH)

    if missing_valid:
        priv = crypto.generate_rsa_private_key()
        pem = crypto.private_key_to_pem_pkcs1(priv)
        exp = crypto.in_seconds(3600)
        db.insert_key(pem, exp, path=DB_PATH)


# ============== Helpers ==============

def _get_credentials_or_body(
    creds: Optional[HTTPBasicCredentials],
    body: Optional[LoginModel],
) -> LoginModel:
    # Prefer JSON body
    if body and body.username:
        return body

    # Fallback to HTTP Basic
    if creds and creds.username:
        return LoginModel(username=creds.username, password=creds.password or "")

    raise HTTPException(status_code=400, detail="Missing credentials")


# ============== /register ==============

@app.post("/register", status_code=status.HTTP_201_CREATED)
async def register_user(payload: RegisterModel):
    """
    Body: {"username": "...", "email": "..."}
    Returns: {"password": "<UUIDv4>"}
    """
    username = payload.username
    email = payload.email

    if not username:
        raise HTTPException(status_code=400, detail="username is required")

    raw_password = str(uuid4())          # Generate UUIDv4 password
    password_hash = ph.hash(raw_password)

    try:
        db.insert_user(
            username=username,
            password_hash=password_hash,
            email=email,
            path=DB_PATH,
        )
    except sqlite3.IntegrityError:
        # username or email already exists
        raise HTTPException(status_code=409, detail="username or email already exists")

    # Return only the generated password
    return {"password": raw_password}


# ============== /auth ==============

@app.post("/auth")
async def post_auth(
    request: Request,
    expired: bool = Query(default=False),
    creds: Optional[HTTPBasicCredentials] = Depends(security, use_cache=False),
    body: Optional[LoginModel] = Body(default=None),
):
    # Rate limit per IP
    client_ip = request.client.host if request.client else "unknown"
    if not _check_rate_limit(client_ip):
        raise HTTPException(status_code=429, detail="Too Many Requests")

    login = _get_credentials_or_body(creds, body)

    # Look up user and verify Argon2 hash
    user_row = db.get_user_by_username(login.username, path=DB_PATH)
    if not user_row:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    user_id, username, password_hash = user_row

    try:
        ph.verify(password_hash, login.password)
    except VerifyMismatchError:
        raise HTTPException(status_code=401, detail="Invalid username or password")

    # Fetch key (expired or valid) and sign JWT
    row = db.fetch_one_key(expired=expired, path=DB_PATH)
    if not row:
        raise HTTPException(
            status_code=503,
            detail="No key available for requested state",
        )

    kid, pem, key_exp = row
    private_key = crypto.load_private_key_from_pem(pem)

    claims = {
        "sub": username,
        "iat": int(time.time()),
        "exp": int(time.time()) + 900,
    }
    token = jwt.encode(
        payload=claims,
        key=private_key,
        algorithm=JWT_ALG,
        headers={"kid": str(kid)},
    )

    # Log ONLY successful auths
    db.insert_auth_log(user_id=user_id, request_ip=client_ip, path=DB_PATH)
    db.update_last_login(user_id, path=DB_PATH)

    return {"token": token}


# ============== JWKS endpoint ==============

@app.get("/.well-known/jwks.json")
async def get_jwks():
    keys = []
    for kid, pem, exp in db.fetch_valid_keys(path=DB_PATH):
        keys.append(crypto.jwk_from_private_pem(pem, kid=str(kid)))
    return {"keys": keys}
