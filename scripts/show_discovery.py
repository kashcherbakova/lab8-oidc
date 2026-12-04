"""Виводить основні адреси з OIDC discovery realm oidc-lab."""
import os

import httpx

KC = os.environ.get("KEYCLOAK_URL", "http://localhost:8080")
conf = httpx.get(f"{KC}/realms/oidc-lab/.well-known/openid-configuration").json()
for key in ("issuer", "authorization_endpoint", "token_endpoint", "jwks_uri", "end_session_endpoint"):
    print(f"{key:24} {conf[key]}")
