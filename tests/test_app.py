import json
import os
import tempfile
from importlib import reload
from fastapi.testclient import TestClient

_tmpdir = tempfile.TemporaryDirectory()
os.environ["DB_PATH"] = os.path.join(_tmpdir.name, "totally_not_my_privateKeys.db")
import app.main as main_mod
reload(main_mod)  # ensure app sees DB_PATH

def test_jwks_has_only_valid_keys():
    with TestClient(main_mod.app) as client:
        r = client.get("/.well-known/jwks.json")
        assert r.status_code == 200
        jwks = r.json()
        assert "keys" in jwks and len(jwks["keys"]) >= 1
        for k in jwks["keys"]:
            assert k["kty"] == "RSA" and k["alg"] == "RS256"
            assert "n" in k and "e" in k and "kid" in k

def test_post_auth_valid_key_basic_auth():
    with TestClient(main_mod.app) as client:
        r = client.post("/auth", auth=("userABC", "password123"))
        assert r.status_code == 200
        token = r.json()["token"]
        assert token.count(".") == 2

def test_post_auth_expired_key_query_param():
    with TestClient(main_mod.app) as client:
        r = client.post("/auth?expired=true", auth=("userABC", "password123"))
        assert r.status_code == 200
        token = r.json()["token"]
        assert token.count(".") == 2

def test_post_auth_accepts_json_body():
    with TestClient(main_mod.app) as client:
        r = client.post(
            "/auth",
            headers={"Content-Type": "application/json"},
            data=json.dumps({"username": "userABC", "password": "password123"}),
        )
        assert r.status_code == 200
