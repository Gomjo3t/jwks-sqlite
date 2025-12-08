from __future__ import annotations
import base64
import os
import time
from typing import Dict, Tuple

from cryptography.hazmat.primitives import serialization, hashes, padding
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
from cryptography.hazmat.backends import default_backend


# ===================== RSA HELPERS =====================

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


# ===================== AES HELPERS =====================

_NOT_MY_KEY = os.getenv("NOT_MY_KEY")
if _NOT_MY_KEY is None:
    raise RuntimeError("Environment variable NOT_MY_KEY must be set")

# Derive a 32-byte AES key from NOT_MY_KEY using SHA-256
digest = hashes.Hash(hashes.SHA256(), backend=default_backend())
digest.update(_NOT_MY_KEY.encode("utf-8"))
_AES_KEY = digest.finalize()  # 32 bytes → AES-256


def encrypt_private_key(plaintext_pem: str) -> tuple[bytes, bytes]:
    """
    Encrypts the PEM private key with AES-256-CBC.
    Returns (ciphertext_bytes, iv_bytes).
    """
    iv = os.urandom(16)

    padder = padding.PKCS7(128).padder()
    padded = padder.update(plaintext_pem.encode("utf-8")) + padder.finalize()

    cipher = Cipher(algorithms.AES(_AES_KEY), modes.CBC(iv), backend=default_backend())
    encryptor = cipher.encryptor()
    ct = encryptor.update(padded) + encryptor.finalize()

    return ct, iv


def decrypt_private_key(ciphertext: bytes, iv: bytes) -> str:
    """
    Decrypts the AES-encrypted private key and returns PEM string.
    """
    cipher = Cipher(algorithms.AES(_AES_KEY), modes.CBC(iv), backend=default_backend())
    decryptor = cipher.decryptor()
    padded = decryptor.update(ciphertext) + decryptor.finalize()

    unpadder = padding.PKCS7(128).unpadder()
    plaintext = unpadder.update(padded) + unpadder.finalize()
    return plaintext.decode("utf-8")

