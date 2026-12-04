import { useEffect, useState } from 'react'
import { keycloak } from './keycloak'
import { onExchange } from './api'
import { loadSessions, resetSession, sendSecureMessage } from './secureChannel'

const APP_PATH = '/app'
const userName = () => keycloak.idTokenParsed?.name || keycloak.idTokenParsed?.preferred_username // дані з ID token
const toLocal = (iso) => new Date(iso).toLocaleString('uk-UA')

export default function App() {
  const onApp = location.pathname.startsWith(APP_PATH)
  if (onApp && !keycloak.authenticated) {
    keycloak.login({ redirectUri: location.origin + APP_PATH }) // гість відкрив захищену сторінку напряму
    return <p className="center">Перенаправлення на вхід…</p>
  }
  return (
    <>
      <header>
        <div className="brand">Secure Channel <span>· Лабораторна робота №8</span></div>
        {keycloak.authenticated && (
          <div className="user">
            <span>👤 {userName()}</span>
            <button className="ghost" onClick={() => { resetSession(); keycloak.logout({ redirectUri: location.origin + '/' }) }}>Вийти</button>
          </div>
        )}
      </header>
      {onApp ? <SecurePage /> : <PublicPage />}
    </>
  )
}

function PublicPage() {
  return (
    <main className="public">
      <div className="card hero">
        <h1>Захищений обмін повідомленнями</h1>
        <p>RSA + AES шифрування, перевірка цілісності SHA-256 та вхід через OpenID Connect (Keycloak, Authorization Code + PKCE).</p>
        {keycloak.authenticated ? (
          <a className="btn" href={APP_PATH}>Перейти до застосунку</a>
        ) : (
          <div className="actions">
            <button className="btn secondary" onClick={() => keycloak.register({ redirectUri: location.origin + APP_PATH })}>Зареєструватися</button>
            <button className="btn" onClick={() => keycloak.login({ redirectUri: location.origin + APP_PATH })}>Увійти</button>
          </div>
        )}
        <p className="muted">Ви переглядаєте сторінку як {keycloak.authenticated ? `користувач ${userName()}` : 'гість'}.</p>
      </div>
    </main>
  )
}

function SecurePage() {
  const [text, setText] = useState('Тестове повідомлення')
  const [busy, setBusy] = useState(false)
  const [result, setResult] = useState(null)
  const [error, setError] = useState(null)
  const [sessions, setSessions] = useState(null)
  const [log, setLog] = useState([])

  useEffect(() => onExchange((e) => setLog((l) => [...l, e])), [])

  const send = async (e) => {
    e.preventDefault(); setBusy(true); setError(null)
    try { setResult(await sendSecureMessage(text)) } catch (err) { setError(String(err.message ?? err)) } finally { setBusy(false) }
  }
  const refresh = async () => {
    const r = await loadSessions()
    setSessions(r.status === 200 ? r.data : [])
  }

  return (
    <main className="grid">
      <section>
        <div className="card">
          <h2>Вітаємо, {userName()}!</h2>
          <form onSubmit={send} className="row">
            <input value={text} onChange={(e) => setText(e.target.value)} placeholder="Повідомлення" />
            <button className="btn" disabled={busy || !text}>{busy ? 'Надсилання…' : 'Надіслати'}</button>
          </form>
          {error && <p className="err">Помилка: {error}</p>}
          {result && (
            <dl className="result">
              <dt>Початковий текст</dt><dd>{result.text}</dd>
              <dt>Зашифровані дані</dt><dd className="mono">{result.encrypted}</dd>
              <dt>SHA-256</dt><dd className="mono">{result.hash}</dd>
              <dt>Розшифрована відповідь</dt><dd><b>{result.answer}</b></dd>
              <dt>Цілісність відповіді</dt><dd>{result.integrityOk ? '✔ OK' : '✖ порушено'}</dd>
              <dt>Сесія</dt><dd className="mono">{result.sessionId}{result.renewed && <span className="tag warn">нова після 440</span>}</dd>
            </dl>
          )}
        </div>
        <div className="card">
          <div className="row between"><h2>Криптографічні сесії</h2><button className="btn secondary" onClick={refresh}>Оновити</button></div>
          {sessions && (sessions.length === 0 ? <p className="muted">Сесій немає</p> : (
            <table>
              <thead><tr><th>Ідентифікатор</th><th>Стан</th><th>Дійсна до (місцевий час)</th></tr></thead>
              <tbody>{sessions.map((s) => (
                <tr key={s.sessionId}><td className="mono">{s.sessionId}</td>
                  <td><span className={`tag ${s.state === 'valid' ? 'ok' : 'bad'}`}>{s.state}</span></td>
                  <td>{toLocal(s.expiredAt)}</td></tr>
              ))}</tbody>
            </table>
          ))}
        </div>
      </section>
      <section className="card panel">
        <div className="row between"><h2>HTTP-обмін із сервером</h2><button className="ghost" onClick={() => setLog([])}>Очистити</button></div>
        {log.length === 0 && <p className="muted">Запитів ще не було</p>}
        {log.map((e) => <Exchange key={e.id} e={e} />)}
      </section>
    </main>
  )
}

function Exchange({ e }) {
  const s = e.response.status
  const cls = s === 440 ? 'warn' : s >= 400 ? 'bad' : 'ok'
  return (
    <details className="exchange" open>
      <summary>
        <span className="num">#{e.id}</span>
        <span className="method">{e.request.method}</span>
        <span className="url">{e.request.url.replace(/^https?:\/\/[^/]+/, '')}</span>
        <span className={`tag ${cls}`}>{s}</span>
        <span className="muted">{e.response.duration} мс</span>
      </summary>
      <p className="note">{e.note}</p>
      <div className="cols">
        <div><h4>Запит</h4><pre>{fmt({ url: e.request.url, headers: e.request.headers, body: e.request.body })}</pre></div>
        <div><h4>Відповідь</h4><pre>{fmt({ status: s, headers: e.response.headers, body: e.response.body })}</pre></div>
      </div>
    </details>
  )
}

const fmt = (o) => JSON.stringify(o, (k, v) => (v === undefined ? undefined : v), 2)
