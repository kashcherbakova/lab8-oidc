"""Тестові токени: підписуються локальним RSA-ключем замість ключів realm Keycloak."""
import time

import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa

import server.auth as auth

TEST_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)
OTHER_KEY = rsa.generate_private_key(public_exponent=65537, key_size=2048)


def make_token(key=TEST_KEY, **overrides) -> str:
    now = int(time.time())
    claims = {"iss": auth.OIDC_ISSUER, "aud": ["lab-api", "account"], "typ": "Bearer",
              "sub": "test-user", "iat": now, "exp": now + 300}
    claims.update(overrides)
    return jwt.encode(claims, key, algorithm="RS256")


@pytest.fixture(autouse=True)
def local_signing_key(monkeypatch):
    monkeypatch.setattr(auth, "get_signing_key", lambda token: TEST_KEY.public_key())


@pytest.fixture
def auth_headers():
    return {"Authorization": f"Bearer {make_token()}"}
