import { keycloak } from './keycloak'

export const API_URL = import.meta.env.VITE_API_URL ?? 'http://localhost:8000'
const SECRET_FIELDS = ['key', 'iv', 'privateKey', 'private_key', 'secret']

// Маскування для журналу: токен і можливі приватні/симетричні ключі не показуються
const maskHeaders = (h) => Object.fromEntries(Object.entries(h).map(([k, v]) =>
  [k, k.toLowerCase() === 'authorization' ? 'Bearer [приховано]' : v]))
const maskBody = (body) => Array.isArray(body) ? body.map(maskBody) : body && typeof body === 'object'
  ? Object.fromEntries(Object.entries(body).map(([k, v]) => [k, SECRET_FIELDS.includes(k) ? '[приховано]' : v]))
  : body

let listeners = []
let counter = 0
export const onExchange = (fn) => { listeners.push(fn); return () => { listeners = listeners.filter((l) => l !== fn) } }

// Єдиний HTTP-клієнт для власного API: централізовано додає Authorization: Bearer <access_token>
export async function apiFetch(method, path, { headers = {}, body, note } = {}) {
  await keycloak.updateToken(30)
  const reqHeaders = { ...headers, Authorization: `Bearer ${keycloak.token}` }
  if (body !== undefined) reqHeaders['Content-Type'] = 'application/json'
  const started = performance.now()
  const res = await fetch(`${API_URL}${path}`, { method, headers: reqHeaders, body: body === undefined ? undefined : JSON.stringify(body) })
  const duration = Math.round(performance.now() - started)
  const text = await res.text()
  let data = text
  try { data = text ? JSON.parse(text) : null } catch { /* plain text */ }
  const entry = {
    id: ++counter, note,
    request: { method, url: `${API_URL}${path}`, headers: maskHeaders(reqHeaders), body: maskBody(body) },
    response: { status: res.status, duration, headers: Object.fromEntries(res.headers.entries()), body: maskBody(data) },
  }
  listeners.forEach((l) => l(entry))
  return { status: res.status, data, headers: res.headers }
}
