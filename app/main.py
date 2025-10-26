from __future__ import annotations
import os
import time
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, Query, Body
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel
import jwt

from . import db
from . import crypto

app = FastAPI(title="JWKS (SQLite) – SQLi-Safe")
security = HTTPBasic(auto_error=False)

JWT_ALG = "RS256"
DB_PATH = os.getenv("DB_PATH", db.DEFAULT_DB_PATH)

class LoginModel(BaseModel):
    username: str
    password: str

@app.on_event("startup")
def on_startup():
    db.init_db(DB_PATH)
    missing_expired = db.fetch_one_key(expired=True, path=DB_PATH) is None
    missing_valid = db.fetch_one_key(expired=False, path=DB_PATH) is None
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

def _get_credentials_or_body(
    creds: Optional[HTTPBasicCredentials],
    body: Optional[LoginModel],
) -> LoginModel:
    # If JSON body has username, prefer it
    if body and body.username:
        return body

    # Else if HTTP Basic credentials exist, use those
    if creds and creds.username:
        return LoginModel(username=creds.username, password=creds.password or "")

    # Otherwise reject
    raise HTTPException(status_code=400, detail="Missing credentials")

@app.post("/auth")
async def post_auth(
    expired: bool = Query(default=False),
    creds: Optional[HTTPBasicCredentials] = Depends(security, use_cache=False),
    body: Optional[LoginModel] = Body(default=None),

):
    _ = _get_credentials_or_body(creds, body)
    row = db.fetch_one_key(expired=expired, path=DB_PATH)
    if not row:
        raise HTTPException(status_code=503, detail="No key available for requested state")
    kid, pem, key_exp = row
    private_key = crypto.load_private_key_from_pem(pem)
    claims = {"sub": "userABC", "iat": int(time.time()), "exp": int(time.time()) + 900}
    token = jwt.encode(payload=claims, key=private_key, algorithm=JWT_ALG, headers={"kid": str(kid)})
    return {"token": token}

@app.get("/.well-known/jwks.json")
async def get_jwks():
    keys = []
    for kid, pem, exp in db.fetch_valid_keys(path=DB_PATH):
        keys.append(crypto.jwk_from_private_pem(pem, kid=str(kid)))
    return {"keys": keys}
