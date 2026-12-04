"""Перевірка Bearer access token, виданого Keycloak (OIDC)."""
import os

import jwt
from fastapi import HTTPException, Request

OIDC_ISSUER = os.environ.get("OIDC_ISSUER", "http://localhost:8080/realms/oidc-lab")
# Ключі realm (JWKS); всередині docker compose API звертається до Keycloak за внутрішньою адресою
OIDC_JWKS_URL = os.environ.get("OIDC_JWKS_URL", f"{OIDC_ISSUER}/protocol/openid-connect/certs")
OIDC_AUDIENCE = os.environ.get("OIDC_AUDIENCE", "lab-api")

_jwks_client = jwt.PyJWKClient(OIDC_JWKS_URL, cache_keys=True)


def get_signing_key(token: str):
    return _jwks_client.get_signing_key_from_jwt(token).key


def _unauthorized(reason: str) -> HTTPException:
    return HTTPException(status_code=401, detail=f"Unauthorized: {reason}",
                         headers={"WWW-Authenticate": 'Bearer realm="lab-api"'})


def require_access_token(request: Request) -> dict:
    """Спільна політика для всіх прикладних маршрутів: валідний access token Keycloak з aud=lab-api."""
    header = request.headers.get("Authorization", "")
    scheme, _, token = header.partition(" ")
    if scheme.lower() != "bearer" or not token:
        raise _unauthorized("відсутній Bearer-токен")
    try:
        claims = jwt.decode(
            token,
            get_signing_key(token),          # підпис перевіряється публічним ключем realm
            algorithms=["RS256"],
            issuer=OIDC_ISSUER,              # iss
            audience=OIDC_AUDIENCE,          # aud має містити lab-api
            options={"require": ["exp", "iss", "aud"]},  # exp перевіряється автоматично
        )
    except Exception as e:  # noqa: BLE001
        raise _unauthorized(f"недійсний токен ({type(e).__name__})")
    if claims.get("typ") != "Bearer":        # ID token (typ=ID) не приймається як access token
        raise _unauthorized("очікується access token")
    request.state.claims = claims
    return claims
