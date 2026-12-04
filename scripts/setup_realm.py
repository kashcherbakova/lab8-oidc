"""Налаштування realm oidc-lab у Keycloak через Admin REST API (аналог ручних кроків у консолі адміністратора).

Запуск:  KEYCLOAK_ADMIN_PASSWORD=... python scripts/setup_realm.py
Скрипт ідемпотентний: наявні об'єкти не перестворюються. client_secret не виводиться —
його слід отримати на вкладці Clients → lab-console → Credentials.
"""
import os

import httpx

KC = os.environ.get("KEYCLOAK_URL", "http://localhost:8080")
REALM = "oidc-lab"
SPA_URL = os.environ.get("SPA_URL", "http://localhost:4200")


def audience_mapper() -> dict:
    # Mapper типу Audience у виділеному client scope: aud access token містить lab-api
    return {
        "name": "lab-api-audience",
        "protocol": "openid-connect",
        "protocolMapper": "oidc-audience-mapper",
        "config": {
            "included.custom.audience": "lab-api",
            "access.token.claim": "true",
            "id.token.claim": "false",
            "introspection.token.claim": "true",
        },
    }


SPA_CLIENT = {
    "clientId": "lab-spa",
    "protocol": "openid-connect",
    "publicClient": True,                 # Client authentication: Off
    "standardFlowEnabled": True,          # Authorization Code Flow
    "implicitFlowEnabled": False,
    "directAccessGrantsEnabled": False,
    "redirectUris": [f"{SPA_URL}/*"],
    "webOrigins": [SPA_URL],
    "attributes": {
        "pkce.code.challenge.method": "S256",
        "post.logout.redirect.uris": f"{SPA_URL}/*",
    },
    "protocolMappers": [audience_mapper()],
}

CONSOLE_CLIENT = {
    "clientId": "lab-console",
    "protocol": "openid-connect",
    "publicClient": False,                # Client authentication: On
    "clientAuthenticatorType": "client-secret",
    "serviceAccountsEnabled": True,       # Service account roles: On (client_credentials)
    "standardFlowEnabled": False,
    "implicitFlowEnabled": False,
    "directAccessGrantsEnabled": False,
    "protocolMappers": [audience_mapper()],
}


def main() -> None:
    password = os.environ["KEYCLOAK_ADMIN_PASSWORD"]
    with httpx.Client(base_url=KC, timeout=30) as http:
        token = http.post("/realms/master/protocol/openid-connect/token", data={
            "grant_type": "password", "client_id": "admin-cli", "username": "admin", "password": password,
        }).raise_for_status().json()["access_token"]
        http.headers["Authorization"] = f"Bearer {token}"

        r = http.post("/admin/realms", json={"realm": REALM, "enabled": True, "registrationAllowed": True})
        print(f"realm {REALM}: {'створено' if r.status_code == 201 else 'вже існує' if r.status_code == 409 else r.text}")
        http.put(f"/admin/realms/{REALM}", json={"registrationAllowed": True}).raise_for_status()

        for client in (SPA_CLIENT, CONSOLE_CLIENT):
            r = http.post(f"/admin/realms/{REALM}/clients", json=client)
            status = "створено" if r.status_code == 201 else "вже існує" if r.status_code == 409 else r.text
            print(f"client {client['clientId']}: {status}")


if __name__ == "__main__":
    main()
