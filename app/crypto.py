from __future__ import annotations
import base64
import time
from typing import Dict, Tuple
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

def generate_rsa_private_key(bits: int = 2048):
    return rsa.generate_private_key(public_exponent=65537, key_size=bits)

def private_key_to_pem_pkcs1(priv) -> str:
    pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.TraditionalOpenSSL,  # PKCS#1
        encryption_algorithm=serialization.NoEncryption(),
    )
    return pem.decode("utf-8")

def load_private_key_from_pem(pem: str):
    return serialization.load_pem_private_key(pem.encode("utf-8"), password=None)

def b64url_uint(n: int) -> str:
    b = n.to_bytes((n.bit_length() + 7) // 8, byteorder="big")
    return base64.urlsafe_b64encode(b).rstrip(b"=").decode("ascii")

def rsa_private_pem_to_jwk_fields(pem: str) -> Tuple[str, str]:
    priv = load_private_key_from_pem(pem)
    pub_nums = priv.public_key().public_numbers()
    n = b64url_uint(pub_nums.n)
    e = b64url_uint(pub_nums.e)
    return n, e

def jwk_from_private_pem(pem: str, kid: str) -> Dict:
    n, e = rsa_private_pem_to_jwk_fields(pem)
    return {"kty": "RSA", "use": "sig", "alg": "RS256", "kid": str(kid), "n": n, "e": e}

def now_s() -> int:
    return int(time.time())

def in_seconds(delta: int) -> int:
    return now_s() + int(delta)
