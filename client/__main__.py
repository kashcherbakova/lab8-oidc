"""Консольний клієнт: захищений канал із сервером, термін дії сесії, перевірка цілісності.
Автентифікація в Web API — OAuth 2.0 Client Credentials (Keycloak, клієнт lab-console)."""
import json
import os
import sys
import time
import uuid
from datetime import datetime

import httpx

from crypto_lib import AesKey, AesService, HashService, RsaService

BASE_URL = os.environ.get("SERVER_URL", "http://localhost:8000")
TOKEN_URL = os.environ.get("KEYCLOAK_TOKEN_URL",
                           "http://localhost:8080/realms/oidc-lab/protocol/openid-connect/token")
CLIENT_ID = os.environ.get("LAB_CONSOLE_CLIENT_ID", "lab-console")
SESSION_EXPIRED = 440
TAMPER_PREFIX = "!tamper "  # демонстрація: надіслати повідомлення з навмисно зіпсованим хешем

rsa_service = RsaService()
aes_service = AesService()
hash_service = HashService()


class ClientCredentialsAuth(httpx.Auth):
    """Отримує access token через grant_type=client_credentials і додає його до кожного запиту до API.
    Після спливу строку дії токен запитується повторно тим самим запитом."""

    def __init__(self, client_id: str, client_secret: str):
        self.client_id, self.client_secret = client_id, client_secret
        self.token, self.expires_at = None, 0.0

    def fetch_token(self) -> None:
        r = httpx.post(TOKEN_URL, data={"grant_type": "client_credentials"},
                       auth=(self.client_id, self.client_secret), timeout=10)  # HTTP Basic
        if r.status_code != 200:
            raise SystemExit(f"Keycloak повернув {r.status_code}: {r.json()}")
        body = r.json()
        self.token, self.expires_at = body["access_token"], time.time() + body["expires_in"] - 10
        print(f"  [keycloak] Отримано access token (Bearer [приховано]), строк дії {body['expires_in']} с")

    def auth_flow(self, request):
        if self.token is None or time.time() >= self.expires_at:
            self.fetch_token()
        request.headers["Authorization"] = f"Bearer {self.token}"
        yield request


def to_local(utc_iso: str) -> str:
    """Сервер повертає час в UTC — клієнт показує його в локальному часовому поясі."""
    return datetime.fromisoformat(utc_iso.replace("Z", "+00:00")).astimezone().strftime("%Y-%m-%d %H:%M:%S") + " (місцевий час)"


def open_session(http: httpx.Client) -> tuple[str, AesKey]:
    r = http.get("/api/crypto-keys/rsa-public-key")
    r.raise_for_status()
    public_key, rsa_id = r.text, r.headers["x-rsa-id"]
    aes_key = aes_service.generate_secret_key()
    session_id = str(uuid.uuid4())
    secret = json.dumps({"sessionId": session_id, "key": aes_key.key, "iv": aes_key.iv})
    r = http.post("/api/sessions", headers={"x-rsa-id": rsa_id},
                  json={"data": rsa_service.encrypt(public_key, secret)})
    r.raise_for_status()
    print(f"  [сесія] Нова сесія {session_id} (x-rsa-id = {rsa_id}), "
          f"дійсна до {to_local(r.json()['expiredAt'])}")
    return session_id, aes_key


def send_message(http: httpx.Client, session_id: str, aes_key: AesKey, text: str, tamper: bool) -> httpx.Response:
    digest = hash_service.compute_hash(text)
    if tamper:
        digest = hash_service.compute_hash(text + "!")
    print(f"  [->] SHA-256: {digest}")
    return http.post("/api/messages", headers={"x-session-id": session_id},
                     json={"data": aes_service.encrypt(aes_key, text), "hash": digest})


def show_sessions(http: httpx.Client) -> None:
    r = http.get("/api/sessions")
    print(f"  GET /api/sessions -> {r.status_code}")
    for s in r.json():
        print(f"    {s['sessionId']}  {s['state']:<8} дійсна до {to_local(s['expiredAt'])}")


def main() -> None:
    secret = os.environ.get("LAB_CONSOLE_CLIENT_SECRET")
    if not secret:
        raise SystemExit("Задайте змінну середовища LAB_CONSOLE_CLIENT_SECRET (Clients → lab-console → Credentials)")
    print(f"Secure channel client. Сервер: {BASE_URL}. Команди: /sessions — список сесій, exit — вихід.")
    session = None
    with httpx.Client(base_url=BASE_URL, timeout=10, auth=ClientCredentialsAuth(CLIENT_ID, secret)) as http:
        while True:
            try:
                text = input("\nВведіть повідомлення: ").strip()
            except EOFError:
                break
            if text.lower() in ("exit", "quit"):
                break
            if not text:
                continue
            if text == "/sessions":
                show_sessions(http)
                continue
            tamper = text.startswith(TAMPER_PREFIX)
            text = text.removeprefix(TAMPER_PREFIX)
            try:
                if session is None:
                    session = open_session(http)
                r = send_message(http, *session, text, tamper)
                if r.status_code == SESSION_EXPIRED:
                    print(f"  [440] {r.json()['detail']} -> створюємо нову сесію та надсилаємо повторно")
                    session = open_session(http)
                    r = send_message(http, *session, text, tamper)
                if r.status_code != 200:
                    print(f"  [{r.status_code}] Помилка сервера: {r.json()['detail']}")
                    continue
            except httpx.HTTPError as e:
                print(f"Помилка зв'язку з сервером: {e}", file=sys.stderr)
                continue
            body = r.json()
            answer = aes_service.decrypt(session[1], body["data"])
            status = "OK" if hash_service.verify(answer, body["hash"]) else "ПОРУШЕНО"
            print(f"  [<-] Цілісність відповіді: {status}")
            print(f"Відповідь сервера: {answer}")
            print(f"Номер сесії: {session[0]}")


if __name__ == "__main__":
    main()
