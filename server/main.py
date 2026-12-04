"""Web API: RSA-ключі, сесії з терміном дії, обмін зашифрованими повідомленнями з перевіркою цілісності.
Усі маршрути захищені Bearer access token від Keycloak (лабораторна робота №8)."""
import json
import os
import random
from contextlib import asynccontextmanager
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone

from fastapi import Depends, FastAPI, Header, HTTPException, Response
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import PlainTextResponse
from pydantic import BaseModel

from crypto_lib import AesKey, AesService, HashService, RsaKeys, RsaService
from server.auth import require_access_token

# Час життя сесії (хвилини) вичитується з конфігурації (змінна оточення) при старті сервера
SESSION_EXPIRES_IN_MINUTES = float(os.environ.get("SESSION_EXPIRES_IN_MINUTES", "1"))
SESSION_EXPIRED = 440  # кастомний код: сесія закінчилась

rsa_service = RsaService()
aes_service = AesService()
hash_service = HashService()


@dataclass
class Session:
    session_id: str
    aes_key: AesKey
    created_at: datetime  # UTC
    expired_at: datetime  # UTC
    is_valid: bool = True

    def check_expired(self, now: datetime) -> bool:
        if self.is_valid and self.expired_at < now:
            self.is_valid = False  # помічаємо сесію як не валідну
        return not self.is_valid


# In-memory сховища
rsa_storage: dict[int, RsaKeys] = {}
sessions: dict[str, Session] = {}


def utc_now() -> datetime:
    return datetime.now(timezone.utc)


def _store_new_pair() -> int:
    key_id = len(rsa_storage) + 1
    rsa_storage[key_id] = rsa_service.generate_crypto_keys()
    return key_id


@asynccontextmanager
async def lifespan(_: FastAPI):
    # При старті сервер генерує 10 пар RSA-ключів
    rsa_storage.clear()
    sessions.clear()
    for _ in range(10):
        _store_new_pair()
    yield


app = FastAPI(
    lifespan=lifespan,
    title="Secure Channel API",
    description="Лабораторна робота №8: усі маршрути захищені OIDC access token (Keycloak, aud=lab-api)",
    version="3.0.0",
    # Спільна політика автентифікації для всіх прикладних маршрутів
    dependencies=[Depends(require_access_token)],
    responses={401: {"description": "Відсутній або недійсний access token"}},
)

# CORS для SPA: preflight OPTIONS обробляється middleware до перевірки Bearer-токена
app.add_middleware(
    CORSMiddleware,
    allow_origins=os.environ.get("CORS_ORIGINS", "http://localhost:4200").split(","),
    allow_methods=["GET", "POST"],
    allow_headers=["Authorization", "Content-Type", "x-rsa-id", "x-session-id"],
    expose_headers=["x-rsa-id"],
)


class GeneratedKeyResponse(BaseModel):
    id: int


class EncryptedPayload(BaseModel):
    data: str  # base64, зашифровано AES
    hash: str  # SHA-256 (hex) від відкритого тексту


class RsaEncryptedPayload(BaseModel):
    data: str  # base64, зашифровано RSA


class SessionResponse(BaseModel):
    status: str
    sessionId: str
    expiredAt: datetime  # UTC


class SessionInfo(BaseModel):
    sessionId: str
    state: str  # valid | invalid
    createdAt: datetime  # UTC
    expiredAt: datetime  # UTC


def valid_session(x_session_id: str = Header(...)) -> Session:
    """Спільна перевірка сесії для всіх обробників (аналог action filter): 404 – немає, 440 – закінчилась."""
    session = sessions.get(x_session_id)
    if session is None:
        raise HTTPException(status_code=404, detail=f"Сесію {x_session_id} не знайдено")
    if session.check_expired(utc_now()):
        raise HTTPException(status_code=SESSION_EXPIRED,
                            detail=f"Термін дії сесії закінчився {session.expired_at.isoformat(timespec='seconds')}")
    return session


@app.post("/api/crypto-keys/generate/rsa-keys", response_model=GeneratedKeyResponse, tags=["RSA keys"],
          responses={400: {"description": "Помилка генерації ключів"}})
def generate_rsa_keys():
    """Генерує пару ключів RSA, зберігає в пам'яті та повертає її ідентифікатор."""
    try:
        return GeneratedKeyResponse(id=_store_new_pair())
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Не вдалося згенерувати ключі: {e}")


@app.get("/api/crypto-keys/rsa-public-key/{key_id}", response_class=PlainTextResponse, tags=["RSA keys"],
         responses={404: {"description": "Пару ключів не знайдено"}})
def get_public_key(key_id: int):
    """Повертає публічний ключ (base64) за ідентифікатором пари або 404."""
    keys = rsa_storage.get(key_id)
    if keys is None:
        raise HTTPException(status_code=404, detail=f"Пару ключів з id={key_id} не знайдено")
    return keys.public_key


@app.get("/api/crypto-keys/rsa-public-key", response_class=PlainTextResponse, tags=["RSA keys"])
def get_random_public_key(response: Response):
    """Повертає випадково обраний публічний ключ; id пари — у заголовку x-rsa-id."""
    key_id = random.choice(list(rsa_storage))
    response.headers["x-rsa-id"] = str(key_id)
    return rsa_storage[key_id].public_key


@app.post("/api/sessions", response_model=SessionResponse, tags=["Sessions"],
          responses={400: {"description": "Некоректні дані"}, 404: {"description": "Пару ключів не знайдено"}})
def create_session(payload: RsaEncryptedPayload, x_rsa_id: int = Header(...)):
    """Приймає зашифровані RSA дані {sessionId, key, iv}, зберігає сесію з терміном дії ExpiredAt (UTC)."""
    keys = rsa_storage.get(x_rsa_id)
    if keys is None:
        raise HTTPException(status_code=404, detail=f"Пару ключів з id={x_rsa_id} не знайдено")
    try:
        info = json.loads(rsa_service.decrypt(keys.private_key, payload.data))
        now = utc_now()
        session = Session(info["sessionId"], AesKey(key=info["key"], iv=info["iv"]),
                          created_at=now, expired_at=now + timedelta(minutes=SESSION_EXPIRES_IN_MINUTES))
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Некоректні дані сесії: {e}")
    sessions[session.session_id] = session
    return SessionResponse(status="ok", sessionId=session.session_id, expiredAt=session.expired_at)


@app.get("/api/sessions", response_model=list[SessionInfo], tags=["Sessions"])
def list_sessions():
    """Повертає інформацію про всі сесії: ідентифікатор, стан (valid/invalid), термін дії (UTC)."""
    now = utc_now()
    return [SessionInfo(sessionId=s.session_id, state="invalid" if s.check_expired(now) else "valid",
                        createdAt=s.created_at, expiredAt=s.expired_at)
            for s in sessions.values()]


@app.post("/api/messages", response_model=EncryptedPayload, tags=["Secure channel"],
          responses={400: {"description": "Некоректні дані або порушена цілісність"},
                     404: {"description": "Сесію не знайдено"},
                     440: {"description": "Термін дії сесії закінчився"}})
def exchange_message(payload: EncryptedPayload, session: Session = Depends(valid_session)):
    """Розшифровує повідомлення, перевіряє його хеш, додає час отримання (UTC), шифрує відповідь."""
    try:
        text = aes_service.decrypt(session.aes_key, payload.data)
    except Exception as e:  # noqa: BLE001
        raise HTTPException(status_code=400, detail=f"Не вдалося розшифрувати повідомлення: {e}")
    if not hash_service.verify(text, payload.hash):
        print(f"[server] session={session.session_id} INTEGRITY CHECK FAILED")
        raise HTTPException(status_code=400, detail="Перевірка цілісності не пройдена: хеш не співпадає")
    print(f"[server] session={session.session_id} hash OK, received: {text}")
    answer = f"{text}. Received: {utc_now().isoformat(timespec='seconds')}"
    return EncryptedPayload(data=aes_service.encrypt(session.aes_key, answer), hash=hash_service.compute_hash(answer))
