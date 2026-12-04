# Лабораторна робота №8 — інтеграція OpenID Connect у розподілену систему

Розвиток робіт №6–7 (RSA + AES, перевірка цілісності SHA-256, термін дії сесій, `GET /api/sessions`):

- **SPA** (`spa/`, React + Vite + `keycloak-js`): вхід, реєстрація та вихід через Keycloak
  (Authorization Code Flow + PKCE S256), захищена сторінка `/app`, шифрований обмін повідомленнями (WebCrypto),
  список сесій і панель **HTTP-обмін із сервером** (токен маскується як `Bearer [приховано]`).
- **Web API** (`server/`, FastAPI): усі прикладні маршрути захищені Bearer access token — перевіряються підпис (JWKS realm),
  `iss`, наявність `lab-api` в `aud`, строк дії та `typ=Bearer` (ID token відхиляється). CORS для `http://localhost:4200`.
- **Консольний клієнт** (`client/`): OAuth 2.0 Client Credentials (`lab-console`), автоматичне оновлення токена.
- **Keycloak** — `compose.yaml` (разом з API).

## Запуск

1. Пароль адміністратора Keycloak:
   ```
   cp .env.example .env        # задайте KEYCLOAK_ADMIN_PASSWORD
   ```
2. Keycloak і Web API:
   ```
   docker compose up -d --build
   ```
   Консоль адміністратора: http://localhost:8080/admin (користувач `admin`).
3. Налаштування realm (автоматично, або вручну за таблицею нижче):
   ```
   pip install -r requirements.txt
   KEYCLOAK_ADMIN_PASSWORD=... python scripts/setup_realm.py
   python scripts/show_discovery.py          # issuer, authorization/token/jwks/end_session endpoints
   ```
4. SPA:
   ```
   cd spa && npm install && npm run dev      # http://localhost:4200
   ```

### Налаштування realm `oidc-lab` вручну
| Що | Значення |
|---|---|
| Realm settings → Login | User registration: **On** |
| Клієнт `lab-spa` (OpenID Connect) | Client authentication **Off**; Standard flow **On**; Implicit flow, Direct access grants **Off**; PKCE method **S256**; Valid redirect URIs і Valid post logout redirect URIs `http://localhost:4200/*`; Web origins `http://localhost:4200` |
| `lab-spa` → Client scopes → `lab-spa-dedicated` | Mapper **Audience**: Included Custom Audience `lab-api`, Add to access token **On** |
| Клієнт `lab-console` | Client authentication **On**; Service account roles **On**; Standard/Implicit/Direct access grants **Off**; Client Authenticator — Client ID and Secret; такий самий Audience-mapper `lab-api` |

## Консольний клієнт
```
# client_secret: Clients → lab-console → Credentials (не зберігайте в репозиторії)
export LAB_CONSOLE_CLIENT_SECRET=...         # PowerShell: $env:LAB_CONSOLE_CLIENT_SECRET="..."
python -m client                             # команди: текст повідомлення, /sessions, exit
```
Перевірка токена вручну (curl запитає секрет):
```
curl --user lab-console --data 'grant_type=client_credentials' http://localhost:8080/realms/oidc-lab/protocol/openid-connect/token
```

## Тести
```
pytest -v
```
Тести перевіряють 401 для всіх маршрутів без токена, з ID token, чужим `aud`/`iss`, простроченим токеном і чужим підписом,
CORS preflight без токена, а також сценарії робіт №6–7.

## Ендпоінти (усі вимагають `Authorization: Bearer <access_token>`)
| Метод | Шлях | Опис |
|---|---|---|
| POST | /api/crypto-keys/generate/rsa-keys | генерує пару RSA |
| GET | /api/crypto-keys/rsa-public-key/{id} | публічний ключ або 404 |
| GET | /api/crypto-keys/rsa-public-key | випадковий публічний ключ, `x-rsa-id` |
| POST | /api/sessions | створення криптографічної сесії (`x-rsa-id`) |
| GET | /api/sessions | список сесій |
| POST | /api/messages | `{data, hash}`, `x-session-id`; 400 — хеш, 440 — сесія закінчилась |
