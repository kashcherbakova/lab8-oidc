// Криптографія в браузері через WebCrypto. Параметри збігаються з сервером (crypto_lib):
// RSA-OAEP + SHA-256 (MGF1 SHA-256), публічний ключ — base64 DER SubjectPublicKeyInfo;
// AES-256-CBC з доповненням PKCS7 (AES-CBC у WebCrypto), ключ і IV — base64; хеш — SHA-256 hex.
const enc = new TextEncoder()
const dec = new TextDecoder()

const toB64 = (buf) => btoa(String.fromCharCode(...new Uint8Array(buf)))
const fromB64 = (b64) => Uint8Array.from(atob(b64), (c) => c.charCodeAt(0))

export async function rsaEncrypt(publicKeyB64, text) {
  const key = await crypto.subtle.importKey('spki', fromB64(publicKeyB64),
    { name: 'RSA-OAEP', hash: 'SHA-256' }, false, ['encrypt'])
  return toB64(await crypto.subtle.encrypt({ name: 'RSA-OAEP' }, key, enc.encode(text)))
}

export function generateAesKey() {
  return { key: toB64(crypto.getRandomValues(new Uint8Array(32))), iv: toB64(crypto.getRandomValues(new Uint8Array(16))) }
}

const importAes = (aesKey) => crypto.subtle.importKey('raw', fromB64(aesKey.key), 'AES-CBC', false, ['encrypt', 'decrypt'])

export async function aesEncrypt(aesKey, text) {
  const key = await importAes(aesKey)
  return toB64(await crypto.subtle.encrypt({ name: 'AES-CBC', iv: fromB64(aesKey.iv) }, key, enc.encode(text)))
}

export async function aesDecrypt(aesKey, cipherB64) {
  const key = await importAes(aesKey)
  return dec.decode(await crypto.subtle.decrypt({ name: 'AES-CBC', iv: fromB64(aesKey.iv) }, key, fromB64(cipherB64)))
}

export async function sha256Hex(text) {
  const digest = await crypto.subtle.digest('SHA-256', enc.encode(text))
  return [...new Uint8Array(digest)].map((b) => b.toString(16).padStart(2, '0')).join('')
}
