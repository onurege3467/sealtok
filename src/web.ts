/**
 * sealtok/web: sign and verify with WebCrypto only (Cloudflare Workers, Vercel Edge, Deno, Bun, browsers).
 * Same wire format as the Node entry, so tokens move freely between them.
 * Supports secret keys (AES-256-GCM, v2.local) and Ed25519 (v1.public), binary format.
 */

import {
  SealtokError, TokenExpiredError, TokenNotBeforeError, InvalidTokenError, MalformedTokenError, ClaimError, InvalidSignatureError, AlgorithmMismatchError,
} from './errors.js'
import { REFRESH_AUDIENCE, isRefresh, type Algorithm, type TimeValue, type TokenHeader, type TokenPayload } from './types/claims.js'

import { createRemoteKeys, isProvider, withProvider, type KeyProvider, type KeySetOptions } from './keyset-core.js'
export type { KeyProvider, KeySetOptions } from './keyset-core.js'
import { applySchema, type StandardSchemaV1, type InferOutput } from './schema.js'
export { SchemaError, type StandardSchemaV1, type InferOutput } from './schema.js'
import { createAdapters, type AuthOptions as CoreAuthOptions } from './auth-core.js'

export type { TimeValue, TokenHeader, TokenPayload } from './types/claims.js'
export { SealtokError, TokenExpiredError, TokenNotBeforeError, InvalidTokenError, MalformedTokenError, ClaimError, InvalidSignatureError, AlgorithmMismatchError }

const subtle = globalThis.crypto.subtle
const enc = new TextEncoder()
const dec = new TextDecoder('utf-8', { fatal: true, ignoreBOM: true }) // keep a leading U+FEFF, as Node does
const MAX_TOKEN = 256 * 1024
const ED_PKCS8 = Uint8Array.from([0x30, 0x2e, 0x02, 0x01, 0x00, 0x30, 0x05, 0x06, 0x03, 0x2b, 0x65, 0x70, 0x04, 0x22, 0x04, 0x20])
const PREFIX = { secret: 'stk_sk_', private: 'stk_ed_sk_', public: 'stk_ed_pk_' } as const

export interface SecretKey { readonly type: 'secret'; readonly bytes: Uint8Array }
export interface PrivateKey { readonly type: 'private'; readonly kind: 'ed25519'; readonly bytes: Uint8Array }
export interface PublicKey { readonly type: 'public'; readonly kind: 'ed25519'; readonly bytes: Uint8Array }
export type SigningKey = SecretKey | PrivateKey
export type VerifyingKey = SecretKey | PublicKey
export type VerifyingKeys = VerifyingKey | readonly VerifyingKey[] | KeyProvider<VerifyingKey>
export type AnyKey = SecretKey | PrivateKey | PublicKey

export interface SignOptions {
  expiresIn?: TimeValue
  notBefore?: TimeValue
  issuer?: string
  audience?: string | string[]
  subject?: string
  /** Token id; a random UUID by default. `false` leaves it out. */
  jti?: string | (() => string) | false
}

export interface VerifyOptions {
  issuer?: string | string[]
  audience?: string | string[]
  /** Seconds of clock drift to allow */
  clockTolerance?: number
  maxAge?: TimeValue
  requireExpiration?: boolean
  complete?: boolean
  /** Standard Schema (Zod, Valibot, ArkType…) checked against the payload */
  schema?: StandardSchemaV1
}

export interface DecodedToken<T = Record<string, unknown>> {
  header: TokenHeader
  payload: TokenPayload<T>
  /** Second token segment, as in Node: the signature, or iv | ciphertext | tag for secret keys */
  signature: Uint8Array
}

// ---- keys -------------------------------------------------------------

const CK = new WeakMap<object, CryptoKey>()
const RAW = new WeakMap<object, Uint8Array>()

function make<T extends AnyKey>(fields: Omit<T, 'bytes'>, bytes: Uint8Array): T {
  const own = new Uint8Array(bytes) // a real copy: Buffer.slice() would share the caller's memory
  const k = Object.defineProperty({ ...fields }, 'bytes', { get: () => new Uint8Array(own), enumerable: true }) as T
  RAW.set(k, own)
  return Object.freeze(k)
}

const cat = (...parts: Uint8Array[]): Uint8Array => {
  const out = new Uint8Array(parts.reduce((n, p) => n + p.length, 0))
  let o = 0
  for (const p of parts) { out.set(p, o); o += p.length }
  return out
}

async function cryptoKey(k: AnyKey): Promise<CryptoKey> {
  let c = CK.get(k)
  if (c) return c
  const raw = RAW.get(k) ?? k.bytes
  if (k.type === 'secret') {
    if (raw.length !== 32) throw new TypeError('Secret key must be 32 bytes')
    c = await subtle.importKey('raw', raw, 'AES-GCM', false, ['encrypt', 'decrypt'])
  } else if (k.type === 'private') {
    c = await subtle.importKey('pkcs8', cat(ED_PKCS8, raw), 'Ed25519', false, ['sign'])
  } else {
    c = await subtle.importKey('raw', raw, 'Ed25519', false, ['verify'])
  }
  CK.set(k, c)
  return c
}

export const keys = {
  /** Random 32-byte secret, or one derived from a high-entropy string (>= 32 chars) exactly as the Node entry does */
  async secret(from?: string | Uint8Array): Promise<SecretKey> {
    if (from === undefined) return make<SecretKey>({ type: 'secret' }, crypto.getRandomValues(new Uint8Array(32)))
    if (typeof from !== 'string') {
      if (from.length !== 32) throw new TypeError('Secret buffer must be exactly 32 bytes')
      return make<SecretKey>({ type: 'secret' }, from)
    }
    if (from.length < 32) throw new TypeError('Secret string must be at least 32 characters')
    const ikm = await subtle.importKey('raw', enc.encode(from), 'HKDF', false, ['deriveBits'])
    const bits = await subtle.deriveBits({ name: 'HKDF', hash: 'SHA-256', salt: new Uint8Array(0), info: enc.encode('sealtok/v1/secret') }, ikm, 256)
    return make<SecretKey>({ type: 'secret' }, new Uint8Array(bits))
  },

  /** Ed25519 key pair */
  async pair(): Promise<{ privateKey: PrivateKey; publicKey: PublicKey }> {
    const kp = (await subtle.generateKey('Ed25519', true, ['sign', 'verify'])) as CryptoKeyPair
    const priv = new Uint8Array(await subtle.exportKey('pkcs8', kp.privateKey)).slice(-32)
    const pub = new Uint8Array(await subtle.exportKey('raw', kp.publicKey))
    return {
      privateKey: make<PrivateKey>({ type: 'private', kind: 'ed25519' }, priv),
      publicKey: make<PublicKey>({ type: 'public', kind: 'ed25519' }, pub),
    }
  },

  /** Serialize a key; the string is the same as keys.export() in Node */
  export(key: AnyKey): string {
    return PREFIX[key.type] + b64e(RAW.get(key) ?? key.bytes)
  },

  /** JSON body for a key set endpoint (public keys only, newest first) */
  toKeySet(list: readonly PublicKey[]): { keys: string[] } {
    if (list.some((k) => k?.type !== 'public')) throw new TypeError('toKeySet() takes public keys only') // [] withdraws every key
    return { keys: list.map((k) => keys.export(k)) }
  },

  /** Parse a key string from keys.export() (Node or web). ML-DSA keys are not supported here. */
  async import(str: string): Promise<AnyKey> {
    for (const [type, p] of Object.entries(PREFIX) as [AnyKey['type'], string][]) {
      if (!str.startsWith(p)) continue
      const bytes = b64d(str.slice(p.length))
      if (bytes.length !== 32) throw new TypeError(`Invalid ${type} key length`)
      return type === 'secret' ? make<SecretKey>({ type }, bytes) : make<AnyKey>({ type, kind: 'ed25519' } as never, bytes)
    }
    if (str.startsWith('stk_pq_')) throw new TypeError('ML-DSA keys need the Node entry (sealtok)')
    throw new TypeError('Unknown key format')
  },
}

// ---- encoding ---------------------------------------------------------

function b64e(b: Uint8Array): string {
  let s = ''
  for (let i = 0; i < b.length; i += 0x8000) s += String.fromCharCode(...b.subarray(i, i + 0x8000))
  return btoa(s).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')
}

function b64d(s: string): Uint8Array {
  if (!/^[A-Za-z0-9_-]*$/.test(s)) throw new MalformedTokenError('Invalid base64url')
  if (s.length % 4 === 1) throw new MalformedTokenError('Invalid base64url') // atob would throw a DOMException
  const bin = atob(s.replace(/-/g, '+').replace(/_/g, '/') + '='.repeat((4 - (s.length % 4)) % 4))
  const out = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i++) out[i] = bin.charCodeAt(i)
  return out
}

const LONG = 0xffff
const HEADERS = { local: Uint8Array.from([2, 1, 1]), public: Uint8Array.from([1, 2, 1]) } // v2.local / v1.public, binary

function field(marker: number, v: Uint8Array): Uint8Array {
  const long = v.length >= LONG
  const h = new Uint8Array(long ? 7 : 3)
  const dv = new DataView(h.buffer)
  h[0] = marker
  dv.setUint16(1, long ? LONG : v.length)
  if (long) dv.setUint32(3, v.length)
  return cat(h, v)
}

function num(marker: number, v: number): Uint8Array {
  const b = new Uint8Array(7)
  b[0] = marker
  new DataView(b.buffer).setUint16(1, 4)
  if (!Number.isInteger(v) || v < 0 || v > 0xffffffff) throw new Error('Timestamp out of range') // as Node's writer
  new DataView(b.buffer).setUint32(3, v)
  return b
}

/** Body = [2-byte header size][header][payload fields][0x00], identical to BinaryFormat.encode */
function encodeBody(header: Uint8Array, p: TokenPayload): Uint8Array {
  const parts: Uint8Array[] = [Uint8Array.from([0, 3]), header]
  if (p.iss !== undefined) parts.push(field(1, enc.encode(p.iss)))
  if (p.sub !== undefined) parts.push(field(2, enc.encode(p.sub)))
  if (p.aud !== undefined) parts.push(field(3, enc.encode(Array.isArray(p.aud) ? p.aud.join('\x00') : p.aud)))
  if (p.exp !== undefined) parts.push(num(4, p.exp))
  if (p.nbf !== undefined) parts.push(num(5, p.nbf))
  if (p.iat !== undefined) parts.push(num(6, p.iat))
  if (p.jti !== undefined) parts.push(field(7, enc.encode(p.jti)))
  if (p.data !== undefined) parts.push(field(8, enc.encode(JSON.stringify(p.data))))
  parts.push(new Uint8Array(1))
  return cat(...parts)
}

function decodeHeader(b: Uint8Array): TokenHeader {
  const [v, p, f] = b
  if ((v !== 1 && v !== 2 && v !== 3) || (p !== 1 && p !== 2) || (f !== 1 && f !== 2)) throw new MalformedTokenError('Invalid token header')
  return { version: v === 1 ? 'v1' : v === 2 ? 'v2' : 'v3', purpose: p === 1 ? 'local' : 'public', format: f === 1 ? 'binary' : 'protobuf' } as TokenHeader
}

function decodeBody(b: Uint8Array): { header: TokenHeader; payload: TokenPayload } {
  const dv = new DataView(b.buffer, b.byteOffset, b.byteLength)
  if (b.length < 2) throw new MalformedTokenError('Invalid token: buffer too short')
  const hs = dv.getUint16(0)
  if (b.length < 2 + hs || hs < 3) throw new MalformedTokenError('Invalid token: header exceeds buffer')
  const header = decodeHeader(b.subarray(2, 2 + hs))
  const payload: TokenPayload = {}
  let o = 2 + hs
  while (o < b.length) {
    const m = b[o]
    if (m === 0) break
    if (o + 3 > b.length) throw new MalformedTokenError('Invalid payload: truncated data')
    let len = dv.getUint16(o + 1)
    let s = o + 3
    if (len === LONG) {
      if (s + 4 > b.length) throw new MalformedTokenError('Invalid payload: truncated data')
      len = dv.getUint32(s)
      s += 4
    }
    if (s + len > b.length) throw new MalformedTokenError('Invalid payload: data exceeds buffer')
    const str = () => dec.decode(b.subarray(s, s + len))
    const n = () => { if (len !== 4) throw new MalformedTokenError('Invalid payload: bad number field'); return dv.getUint32(s) }
    switch (m) {
      case 1: payload.iss = str(); break
      case 2: payload.sub = str(); break
      case 3: { const a = str(); payload.aud = a.includes('\x00') ? a.split('\x00') : a; break }
      case 4: payload.exp = n(); break
      case 5: payload.nbf = n(); break
      case 6: payload.iat = n(); break
      case 7: payload.jti = str(); break
      case 8: payload.data = JSON.parse(str()); break
    }
    o = s + len
  }
  return { header, payload }
}

const UNITS: Record<string, number> = { s: 1, m: 60, h: 3600, d: 86400, w: 604800, y: 31536000 }
/** Seconds, same rules as the Node entry: a number is seconds, or '30s' '15m' '1h' '7d' '2w' '1y' */
function seconds(v: TimeValue): number {
  if (typeof v === 'number') {
    if (!Number.isFinite(v)) throw new Error(`Invalid time value: ${v}`)
    return v
  }
  const m = /^(\d+)\s*([smhdwy])$/i.exec(v)
  if (!m) throw new Error(`Invalid time format: ${v}. Use format like '1h', '30m', '7d'`)
  return parseInt(m[1]!, 10) * UNITS[m[2]!.toLowerCase()]!
}

// ---- sign / verify ----------------------------------------------------

/** Create a token. Default expiry: 1 hour. */
export async function sign<T extends Record<string, unknown>>(data: T, key: SigningKey, options: SignOptions = {}): Promise<string> {
  if (!key || (key.type !== 'secret' && key.type !== 'private')) throw new TypeError('sign() needs a secret or private key')
  const now = Date.now()
  const p: TokenPayload = { data }
  if (options.issuer) p.iss = options.issuer
  if (options.subject) p.sub = options.subject
  if (options.audience) {
    const a = Array.isArray(options.audience) ? options.audience : [options.audience]
    if (a.some((x) => typeof x !== 'string' || !x || x.includes('\0'))) throw new Error('Audience values must be non-empty strings without NUL (\\0) characters')
    p.aud = options.audience
  }
  p.iat = Math.floor(now / 1000)
  if (options.notBefore) p.nbf = Math.floor((now + seconds(options.notBefore) * 1000) / 1000)
  p.exp = Math.floor((now + seconds(options.expiresIn ?? '1h') * 1000) / 1000)
  if (options.jti !== false) p.jti = typeof options.jti === 'function' ? options.jti() : (options.jti ?? crypto.randomUUID())

  const ck = await cryptoKey(key)
  let token: string
  if (key.type === 'secret') {
    const h = HEADERS.local
    const iv = crypto.getRandomValues(new Uint8Array(12))
    const ct = new Uint8Array(await subtle.encrypt({ name: 'AES-GCM', iv, additionalData: h }, ck, encodeBody(h, p)))
    token = `${b64e(h)}.${b64e(cat(iv, ct))}` // iv | ciphertext | tag, as in Node
  } else {
    const body = cat(HEADERS.public, encodeBody(HEADERS.public, p))
    token = `${b64e(body)}.${b64e(new Uint8Array(await subtle.sign('Ed25519', ck, body)))}`
  }
  if (token.length > MAX_TOKEN) throw new SealtokError(`Token is ${token.length} chars, over maxTokenLength (${MAX_TOKEN})`, 'PAYLOAD_TOO_LARGE')
  return token
}

async function verifyOne<T>(token: string, key: VerifyingKey, o: VerifyOptions): Promise<DecodedToken<T>> {
  if (!key || (key.type !== 'secret' && key.type !== 'public')) throw new TypeError('verify() needs a secret or public key')
  if (typeof token !== 'string' || token.length > MAX_TOKEN) throw new MalformedTokenError('Invalid token format')
  const parts = token.split('.')
  if (parts.length !== 2) throw new MalformedTokenError('Invalid token format')
  const p1 = b64d(parts[0]!), p2 = b64d(parts[1]!)
  if (p1.length < 3) throw new MalformedTokenError('Invalid token header')
  const hb = p1.subarray(0, 3)
  const th = decodeHeader(hb)
  const alg = `${th.version}.${th.purpose}`
  const want = key.type === 'secret' ? ['v1.local', 'v2.local'] : ['v1.public']
  if (!want.includes(alg)) throw new AlgorithmMismatchError(want[0] as Algorithm, alg as Algorithm)
  if (th.format !== 'binary') throw new MalformedTokenError('sealtok/web reads the binary format only')
  const ck = await cryptoKey(key)

  let body: Uint8Array
  if (key.type === 'secret') {
    if (p1.length !== 3) throw new MalformedTokenError('Invalid token header')
    if (p2.length < 28) throw new MalformedTokenError('Ciphertext too short')
    try {
      body = new Uint8Array(await subtle.decrypt({ name: 'AES-GCM', iv: p2.subarray(0, 12), additionalData: hb }, ck, p2.subarray(12)))
    } catch {
      throw new InvalidSignatureError()
    }
  } else {
    if (!(await subtle.verify('Ed25519', ck, p2, p1))) throw new InvalidSignatureError()
    body = p1.subarray(3)
  }

  let d: { header: TokenHeader; payload: TokenPayload }
  try {
    d = decodeBody(body)
  } catch (e) {
    throw e instanceof SealtokError ? e : new MalformedTokenError(`Token verification failed: ${(e as Error).message}`)
  }
  const { header, payload } = d
  if (header.version !== th.version || header.purpose !== th.purpose || header.format !== th.format) throw new MalformedTokenError('Header mismatch')
  if (o.issuer) {
    const iss = Array.isArray(o.issuer) ? o.issuer : [o.issuer]
    if (!payload.iss || !iss.includes(payload.iss)) throw new ClaimError('iss', 'Invalid issuer')
  }
  if (isRefresh(payload.aud) && !(o.audience && ([] as string[]).concat(o.audience).includes(REFRESH_AUDIENCE))) {
    throw new ClaimError('aud', 'Refresh token used where an access token is expected')
  }
  if (o.audience) {
    const want = Array.isArray(o.audience) ? o.audience : [o.audience]
    const got = Array.isArray(payload.aud) ? payload.aud : [payload.aud]
    if (!got.some((a) => a && want.includes(a))) throw new ClaimError('aud', 'Invalid audience')
  }
  const now = Math.floor(Date.now() / 1000), tol = o.clockTolerance || 0
  if (payload.exp === undefined && o.requireExpiration !== false) throw new ClaimError('exp', 'Token has no expiration')
  if (payload.exp !== undefined && now > payload.exp + tol) throw new TokenExpiredError(new Date(payload.exp * 1000))
  if (payload.nbf !== undefined && now < payload.nbf - tol) throw new TokenNotBeforeError(new Date(payload.nbf * 1000))
  if (o.maxAge !== undefined && payload.iat) {
    const end = payload.iat + seconds(o.maxAge)
    if (now > end) throw new TokenExpiredError(new Date(end * 1000))
  }
  return { header, payload: payload as TokenPayload<T>, signature: p2 }
}

const WRONG_KEY = new Set(['INVALID_SIGNATURE', 'ALGORITHM_MISMATCH'])

/** Verify a token and return its payload (or header + claims with `complete: true`). A key list is tried in order. */
export async function verify<S extends StandardSchemaV1>(token: string, key: VerifyingKeys, options: VerifyOptions & { schema: S; complete?: false }): Promise<InferOutput<S>>
export async function verify<S extends StandardSchemaV1>(token: string, key: VerifyingKeys, options: VerifyOptions & { schema: S; complete: true }): Promise<DecodedToken<InferOutput<S>>>
export async function verify<T = Record<string, unknown>>(token: string, key: VerifyingKeys, options?: VerifyOptions & { complete?: false }): Promise<T>
export async function verify<T = Record<string, unknown>>(token: string, key: VerifyingKeys, options: VerifyOptions & { complete: true }): Promise<DecodedToken<T>>
export async function verify<T = Record<string, unknown>>(token: string, key: VerifyingKeys, options: VerifyOptions = {}): Promise<T | DecodedToken<T>> {
  if (isProvider(key)) return withProvider(key, (ks) => (ks.length ? verify<T>(token, ks, options as VerifyOptions & { complete: true }) : Promise.reject(new InvalidSignatureError())), (e) => e instanceof SealtokError && WRONG_KEY.has(e.code))
  const list: readonly VerifyingKey[] = Array.isArray(key) ? key : [key as VerifyingKey]
  if (!list.length) throw new TypeError('verify() needs at least one key')
  for (let i = 0; ; i++) {
    try {
      const d = await verifyOne<T>(token, list[i]!, options)
      if (options.schema) d.payload.data = (await applySchema(options.schema, d.payload.data)) as T
      return options.complete ? d : (d.payload.data as T)
    } catch (e) {
      if (i + 1 === list.length || !(e instanceof SealtokError && WRONG_KEY.has(e.code))) throw e
    }
  }
}

/** Read claims of a signed token WITHOUT verifying. Never trust the result. */
export function inspect<T = Record<string, unknown>>(token: string): DecodedToken<T> {
  const parts = token.split('.')
  if (parts.length !== 2) throw new MalformedTokenError('Invalid token format')
  const p1 = b64d(parts[0]!)
  if (p1.length < 3) throw new MalformedTokenError('Invalid token header')
  if (decodeHeader(p1).purpose === 'local') throw new InvalidTokenError('Cannot decode encrypted tokens without the decryption key')
  try {
    return { ...decodeBody(p1.subarray(3)), signature: b64d(parts[1]!) } as DecodedToken<T>
  } catch (e) {
    throw new MalformedTokenError(`Token decode failed: ${(e as Error).message}`)
  }
}

/** Public keys fetched from a URL serving `{ "keys": [...] }`, cached for `ttl` seconds. Ed25519 keys only on the web. */
export function remoteKeys(url: string, options?: KeySetOptions): KeyProvider<VerifyingKey> {
  return createRemoteKeys<VerifyingKey>(url, async (s) => (await keys.import(s)) as VerifyingKey, options)
}

// ---- middleware for Fetch-API runtimes (Hono, Next.js middleware/route handlers, Workers) ----

export { AuthError, tokenFrom, type HeaderReader } from './auth-core.js'
export type { AuthOptions as BaseAuthOptions, AuthExtras, ExpressLikeRes, FastifyLikeReply, FetchLikeRequest, HonoLikeContext, KoaLikeContext, NodeLikeReq } from './auth-core.js'
export type AuthOptions<T = Record<string, unknown>> = CoreAuthOptions<T, VerifyOptions>
/** honoAuth(key) for Hono, withAuth(key, handler) for any `(req) => Response` handler, authenticate() for anything else */
export const { authenticate, honoAuth, withAuth } = createAdapters<VerifyingKey, VerifyOptions>(verify as never, SealtokError)
