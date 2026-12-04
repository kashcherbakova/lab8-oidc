import { apiFetch } from './api'
import { aesDecrypt, aesEncrypt, generateAesKey, rsaEncrypt, sha256Hex } from './crypto'

const SESSION_EXPIRED = 440
let session = null // { id, aesKey } — AES-ключ зберігається лише в пам'яті

async function openSession() {
  const pk = await apiFetch('GET', '/api/crypto-keys/rsa-public-key', { note: 'Отримання публічного RSA-ключа' })
  const rsaId = pk.headers.get('x-rsa-id')
  const aesKey = generateAesKey()
  const id = crypto.randomUUID()
  const data = await rsaEncrypt(pk.data, JSON.stringify({ sessionId: id, key: aesKey.key, iv: aesKey.iv }))
  const r = await apiFetch('POST', '/api/sessions', { headers: { 'x-rsa-id': rsaId }, body: { data }, note: 'Створення криптографічної сесії' })
  if (r.status !== 200) throw new Error(`Не вдалося створити сесію: ${r.status}`)
  session = { id, aesKey, expiredAt: r.data.expiredAt }
}

async function post(text, data, hash) {
  return apiFetch('POST', '/api/messages', {
    headers: { 'x-session-id': session.id }, body: { data, hash },
    note: `Надсилання повідомлення «${text}»`,
  })
}

// Сценарій з робіт №6–7: сесія → шифрування → хеш → надсилання; при 440 — нова сесія та повтор
export async function sendSecureMessage(text) {
  if (!session) await openSession()
  const hash = await sha256Hex(text)
  let data = await aesEncrypt(session.aesKey, text)
  let r = await post(text, data, hash)
  let renewed = false
  if (r.status === SESSION_EXPIRED) {
    renewed = true
    await openSession()
    data = await aesEncrypt(session.aesKey, text)
    r = await post(text, data, hash)
  }
  if (r.status !== 200) throw new Error(`${r.status}: ${r.data?.detail ?? r.data}`)
  const answer = await aesDecrypt(session.aesKey, r.data.data)
  const integrityOk = (await sha256Hex(answer)) === r.data.hash
  return { text, encrypted: data, hash, answer, integrityOk, sessionId: session.id, renewed }
}

export const loadSessions = () => apiFetch('GET', '/api/sessions', { note: 'Перегляд криптографічних сесій' })
export const resetSession = () => { session = null }
