from __future__ import annotations
import os
import time
import sqlite3
import base64
import uuid
from typing import Optional

from fastapi import FastAPI, Depends, HTTPException, Query, Body, Request
from fastapi.security import HTTPBasic, HTTPBasicCredentials
from pydantic import BaseModel
import jwt

# Security imports
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.primitives import padding, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.backends import default_backend
from argon2 import PasswordHasher
from slowapi import Limiter, _rate_limit_exceeded_handler
from slowapi.util import get_remote_address
from slowapi.errors import RateLimitExceeded

# --- CONFIGURATION ---
JWT_ALG = "RS256"
# Define DB path directly to avoid imports
DB_PATH = os.getenv("DB_PATH", "totally_not_my_privateKeys.db")

# 1. Setup Encryption Key
raw_key = os.getenv('NOT_MY_KEY', 'default_insecure_key_for_dev_only')
import hashlib
ENCRYPTION_KEY = hashlib.sha256(raw_key.encode()).digest()

# 2. Setup Password Hasher
ph = PasswordHasher()

# 3. Setup Rate Limiter
limiter = Limiter(key_func=get_remote_address)

app = FastAPI(title="JWKS (SQLite) – SQLi-Safe + AES + Users")
app.state.limiter = limiter
app.add_exception_handler(RateLimitExceeded, _rate_limit_exceeded_handler)
security = HTTPBasic(auto_error=False)

# --- MODELS ---
class LoginModel(BaseModel):
    username: str
    password: str

class RegisterModel(BaseModel):
    username: str
    email: str

# --- HELPER FUNCTIONS ---
def get_db_connection():
    return sqlite3.connect(DB_PATH)

def encrypt_pem(pem_bytes: bytes) -> str:
    iv = os.urandom(16)
    cipher = Cipher(algorithms.AES(ENCRYPTION_KEY), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    padder = padding.PKCS7(algorithms.AES.block_size).padder()
    padded_data = padder.update(pem_bytes) + padder.finalize()
    ciphertext = encryptor.update(padded_data) + encryptor.finalize()
    return base64.b64encode(iv + ciphertext).decode('utf-8')

def decrypt_pem(encrypted_b64: str) -> bytes:
    data = base64.b64decode(encrypted_b64)
    iv = data[:16]
    ciphertext = data[16:]
    cipher = Cipher(algorithms.AES(ENCRYPTION_KEY), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded_data = decryptor.update(ciphertext) + decryptor.finalize()
    unpadder = padding.PKCS7(algorithms.AES.block_size).unpadder()
    return unpadder.update(padded_data) + unpadder.finalize()

def generate_key_pair():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)

def priv_to_pem(priv):
    return priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,
        encryption_algorithm=serialization.NoEncryption()
    )

def priv_to_jwk(priv_pem, kid):
    priv = serialization.load_pem_private_key(priv_pem, password=None)
    pub = priv.public_key()
    n = pub.public_numbers().n
    e = pub.public_numbers().e
    return {
        "alg": "RS256",
        "kty": "RSA",
        "use": "sig",
        "kid": kid,
        "n": base64.urlsafe_b64encode(n.to_bytes((n.bit_length() + 7) // 8, 'big')).decode('utf-8').rstrip('='),
        "e": base64.urlsafe_b64encode(e.to_bytes((e.bit_length() + 7) // 8, 'big')).decode('utf-8').rstrip('='),
    }

# --- DB INIT ---
@app.on_event("startup")
def on_startup():
    with get_db_connection() as conn:
        c = conn.cursor()
        c.execute('''CREATE TABLE IF NOT EXISTS keys(
            kid INTEGER PRIMARY KEY AUTOINCREMENT,
            key BLOB NOT NULL,
            exp INTEGER NOT NULL
        )''')
        c.execute('''CREATE TABLE IF NOT EXISTS users(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            username TEXT NOT NULL UNIQUE,
            password_hash TEXT NOT NULL,
            email TEXT UNIQUE,
            date_registered TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            last_login TIMESTAMP
        )''')
        c.execute('''CREATE TABLE IF NOT EXISTS auth_logs(
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            request_ip TEXT NOT NULL,
            request_timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            user_id INTEGER,
            FOREIGN KEY(user_id) REFERENCES users(id)
        )''')
        conn.commit()

        # Seed Keys
        now = int(time.time())
        # Expired key
        c.execute("SELECT count(*) FROM keys WHERE exp <= ?", (now,))
        if c.fetchone()[0] == 0:
            pem = priv_to_pem(generate_key_pair())
            c.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (encrypt_pem(pem), now - 3600))
        # Valid key
        c.execute("SELECT count(*) FROM keys WHERE exp > ?", (now,))
        if c.fetchone()[0] == 0:
            pem = priv_to_pem(generate_key_pair())
            c.execute("INSERT INTO keys (key, exp) VALUES (?, ?)", (encrypt_pem(pem), now + 3600))
        conn.commit()

# --- ROUTES ---

@app.post("/register", status_code=201)
async def register(user: RegisterModel):
    generated_password = str(uuid.uuid4())
    pw_hash = ph.hash(generated_password)
    try:
        with get_db_connection() as conn:
            c = conn.cursor()
            c.execute("INSERT INTO users (username, email, password_hash) VALUES (?, ?, ?)", 
                      (user.username, user.email, pw_hash))
            conn.commit()
    except sqlite3.IntegrityError:
        raise HTTPException(status_code=409, detail="Username taken")
    return {"password": generated_password}

@app.post("/auth")
@limiter.limit("10/second")
async def post_auth(request: Request, body: LoginModel):
    with get_db_connection() as conn:
        c = conn.cursor()
        c.execute("SELECT id, password_hash FROM users WHERE username = ?", (body.username,))
        row = c.fetchone()
        if not row:
            raise HTTPException(status_code=401, detail="Invalid credentials")
        
        user_id, stored_hash = row
        try:
            ph.verify(stored_hash, body.password)
        except:
             raise HTTPException(status_code=401, detail="Invalid credentials")
        
        # Log success
        c.execute("INSERT INTO auth_logs (request_ip, user_id) VALUES (?, ?)", 
                  (request.client.host, user_id))
        conn.commit()

        # Get Key
        now = int(time.time())
        c.execute("SELECT kid, key, exp FROM keys WHERE exp > ? LIMIT 1", (now,))
        key_row = c.fetchone()
        if not key_row:
             raise HTTPException(status_code=503, detail="No key found")
        
        kid, encrypted_pem, exp = key_row
        pem_bytes = decrypt_pem(encrypted_pem)
        private_key = serialization.load_pem_private_key(pem_bytes, password=None)
        
        token = jwt.encode({"sub": body.username, "exp": now + 900}, private_key, algorithm=JWT_ALG, headers={"kid": str(kid)})
        return {"token": token}

@app.get("/.well-known/jwks.json")
async def get_jwks():
    now = int(time.time())
    with get_db_connection() as conn:
        c = conn.cursor()
        c.execute("SELECT kid, key, exp FROM keys WHERE exp > ?", (now,))
        rows = c.fetchall()
    
    keys = []
    for kid, encrypted_pem, exp in rows:
        try:
            pem_bytes = decrypt_pem(encrypted_pem)
            keys.append(priv_to_jwk(pem_bytes, str(kid)))
        except: continue
    return {"keys": keys}
