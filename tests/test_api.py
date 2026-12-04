"""Інтеграційні тести: сесії з терміном дії, цілісність даних, список сесій."""
import json
import uuid
from datetime import timedelta

from fastapi.testclient import TestClient

import server.main as srv
from crypto_lib import AesService, HashService, RsaService
from server.main import app
from tests.conftest import make_token


def api():
    return TestClient(app, headers={"Authorization": f"Bearer {make_token()}"})

rsa, aes, hsh = RsaService(), AesService(), HashService()


def open_session(c):
    r = c.get("/api/crypto-keys/rsa-public-key")
    key, sid = aes.generate_secret_key(), str(uuid.uuid4())
    secret = rsa.encrypt(r.text, json.dumps({"sessionId": sid, "key": key.key, "iv": key.iv}))
    resp = c.post("/api/sessions", headers={"x-rsa-id": r.headers["x-rsa-id"]}, json={"data": secret})
    assert resp.status_code == 200
    return sid, key


def send(c, sid, key, text, digest=None):
    return c.post("/api/messages", headers={"x-session-id": sid},
                  json={"data": aes.encrypt(key, text), "hash": digest or hsh.compute_hash(text)})


def test_rsa_endpoints():
    with api() as c:
        new_id = c.post("/api/crypto-keys/generate/rsa-keys").json()["id"]
        assert new_id == 11
        assert c.get(f"/api/crypto-keys/rsa-public-key/{new_id}").status_code == 200
        assert c.get("/api/crypto-keys/rsa-public-key/9999").status_code == 404


def test_message_with_valid_hash():
    with api() as c:
        sid, key = open_session(c)
        r = send(c, sid, key, "Hello")
        assert r.status_code == 200
        answer = aes.decrypt(key, r.json()["data"])
        assert answer.startswith("Hello. Received: ") and answer.endswith("+00:00")  # час в UTC
        assert hsh.verify(answer, r.json()["hash"])


def test_tampered_hash_rejected():
    with api() as c:
        sid, key = open_session(c)
        r = send(c, sid, key, "Hello", digest=hsh.compute_hash("Hacked"))
        assert r.status_code == 400


def test_expired_session_returns_440_and_listed_as_invalid():
    with api() as c:
        sid, key = open_session(c)
        srv.sessions[sid].expired_at -= timedelta(minutes=5)  # імітуємо закінчення терміну дії
        assert send(c, sid, key, "Hello").status_code == 440
        sid2, _ = open_session(c)
        states = {s["sessionId"]: s["state"] for s in c.get("/api/sessions").json()}
        assert states == {sid: "invalid", sid2: "valid"}


def test_unknown_session_404():
    with api() as c:
        r = c.post("/api/messages", headers={"x-session-id": "nope"}, json={"data": "x", "hash": "y"})
        assert r.status_code == 404
