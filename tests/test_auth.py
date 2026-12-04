"""Усі прикладні маршрути вимагають валідний access token (лабораторна робота №8)."""
import time

import pytest
from fastapi.testclient import TestClient

from server.main import app
from tests.conftest import OTHER_KEY, make_token

ROUTES = [
    ("post", "/api/crypto-keys/generate/rsa-keys", {}),
    ("get", "/api/crypto-keys/rsa-public-key/1", {}),
    ("get", "/api/crypto-keys/rsa-public-key", {}),
    ("post", "/api/sessions", {"json": {"data": "x"}, "headers": {"x-rsa-id": "1"}}),
    ("get", "/api/sessions", {}),
    ("post", "/api/messages", {"json": {"data": "x", "hash": "y"}, "headers": {"x-session-id": "s"}}),
]


@pytest.mark.parametrize("method,url,kw", ROUTES, ids=[f"{m.upper()} {u}" for m, u, _ in ROUTES])
def test_every_route_requires_token(method, url, kw):
    with TestClient(app) as c:
        r = getattr(c, method)(url, **kw)
        assert r.status_code == 401
        assert r.headers["www-authenticate"].startswith("Bearer")


@pytest.mark.parametrize("token", [
    make_token(aud="lab-spa", typ="ID"),                  # ID token
    make_token(aud="other-api"),                          # чужа аудиторія
    make_token(iss="http://evil/realms/oidc-lab"),        # чужий issuer
    make_token(exp=int(time.time()) - 60),                # строк дії сплив
    make_token(key=OTHER_KEY),                            # підпис іншим ключем
    "not-a-jwt",
], ids=["id_token", "wrong_aud", "wrong_iss", "expired", "wrong_signature", "not_a_jwt"])
def test_invalid_tokens_rejected(token):
    with TestClient(app) as c:
        assert c.get("/api/sessions", headers={"Authorization": f"Bearer {token}"}).status_code == 401


def test_valid_access_token_accepted(auth_headers):
    with TestClient(app) as c:
        assert c.get("/api/sessions", headers=auth_headers).status_code == 200


def test_cors_preflight_without_token():
    with TestClient(app) as c:
        r = c.options("/api/sessions", headers={
            "Origin": "http://localhost:4200", "Access-Control-Request-Method": "GET",
            "Access-Control-Request-Headers": "authorization,x-session-id"})
        assert r.status_code == 200
        assert r.headers["access-control-allow-origin"] == "http://localhost:4200"
