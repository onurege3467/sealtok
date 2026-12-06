/**
 * Sealtok — minimal API.
 *
 *   const key = keys.secret()
 *   const token = await sign({ userId: 1 }, key, { expiresIn: '1h' })
 *   const { userId } = await verify(token, key)
 *
 * The algorithm is bound to the key type, so a verifier can never be tricked
 * into accepting a token made with a different algorithm.
 */

import { createPrivateKey, createPublicKey, createSecretKey, hkdfSync, randomBytes, randomUUID, scrypt, type KeyObject } from 'node:crypto'
import { Token } from './core/Token.js'
import { Ed25519, MLDSA65 } from './algorithms/index.js'
import { base64UrlDecode, base64UrlEncode } from './utils/index.js'
import { settings } from './algorithms/pool.js'
import type { Algorithm, DecodedToken, TimeValue, TokenFormat, VerifyOptions } from './types/index.js'
import { SealtokError, InvalidSignatureError } from './types/index.js'
import { applySchema, type StandardSchemaV1, type InferOutput } from './schema.js'
export { SchemaError, type StandardSchemaV1, type InferOutput } from './schema.js'
import { createRemoteKeys, isProvider, withProvider, type KeyProvider, type KeySetOptions } from './keyset-core.js'
export type { KeyProvider, KeySetOptions } from './keyset-core.js'

export type KeyKind = 'secret' | 'ed25519' | 'pq'

export interface SecretKey { readonly type: 'secret'; readonly bytes: Buffer }
export interface PrivateKey { readonly type: 'private'; readonly kind: 'ed25519' | 'pq'; readonly bytes: Buffer }
export interface PublicKey { readonly type: 'public'; readonly kind: 'ed25519' | 'pq'; readonly bytes: Buffer }
export type SigningKey = SecretKey | PrivateKey
export type VerifyingKey = SecretKey | PublicKey
export type AnyKey = SecretKey | PrivateKey | PublicKey

export interface SignOptions {
  expiresIn?: TimeValue
  notBefore?: TimeValue
  issuer?: string
  audience?: string | string[]
  subject?: string
  /** Token id; a random UUID by default (so each token can be revoked). `false` leaves it out. */
  jti?: string | (() => string) | false
  format?: TokenFormat
  /** Refuse to create a longer token (default 262144, the same default verify() accepts) */
  maxTokenLength?: number
}

export type SealtokVerifyOptions = Omit<VerifyOptions, 'secret' | 'publicKey' | 'algorithms'> & {
  complete?: boolean
  /** Standard Schema (Zod, Valibot, ArkType…) checked against the payload; verify() then returns its output type */
  schema?: StandardSchemaV1
}

const HKDF_INFO = Buffer.from('sealtok/v1/secret')
const ALG: Record<KeyKind, Algorithm> = { secret: 'v2.local', ed25519: 'v1.public', pq: 'v3.public' }
const PREFIX = { secret: 'stk_sk_', 'private.ed25519': 'stk_ed_sk_', 'public.ed25519': 'stk_ed_pk_', 'private.pq': 'stk_pq_sk_', 'public.pq': 'stk_pq_pk_' } as const

// Key bytes live here, not on the object: `key.bytes` returns a copy, so callers cannot mutate a key in place.
const RAW = new WeakMap<object, Buffer>()
function make<T extends AnyKey>(fields: Omit<T, 'bytes'>, bytes: Buffer): T {
  const k = Object.defineProperty({ ...fields }, 'bytes', { get: () => Buffer.from(bytes), enumerable: true }) as T
  RAW.set(k, Buffer.from(bytes))
  return Object.freeze(k)
}
/** Internal: the key's bytes without a copy (falls back to .bytes for hand-built key objects) */
export const rawBytes = (k: AnyKey): Buffer => RAW.get(k) ?? k.bytes
// Prepared KeyObject per key, built once: node:crypto skips key setup on every call (AES-GCM ~4x faster)
const PREP = new WeakMap<object, KeyObject>()
const DER = {
  'private.ed25519': '302e020100300506032b657004220420',
  'public.ed25519': '302a300506032b6570032100',
  'private.pq': '3034020100300b060960864801650304031204228020',
  'public.pq': '308207b2300b0609608648016503040312038207a100',
} as const
function prepared(k: AnyKey): KeyObject | Buffer {
  let ko = PREP.get(k)
  if (ko) return ko
  const raw = RAW.get(k)
  if (!raw) return k.bytes // hand-built key object: let the algorithm validate the bytes
  if (k.type === 'secret') ko = createSecretKey(raw)
  else {
    const key = Buffer.concat([Buffer.from(DER[`${k.type}.${k.kind}`], 'hex'), raw])
    ko = k.type === 'private' ? createPrivateKey({ key, format: 'der', type: 'pkcs8' }) : createPublicKey({ key, format: 'der', type: 'spki' })
  }
  PREP.set(k, ko)
  return ko
}
const secretOf = (bytes: Buffer): SecretKey => make<SecretKey>({ type: 'secret' }, bytes)
const kindOf = (k: AnyKey): KeyKind => (k.type === 'secret' ? 'secret' : k.kind)

export const keys = {
  /**
   * 32-byte symmetric key. Without an argument a random key is generated.
   * A string must already be high-entropy (>= 32 random chars, e.g. `openssl rand -base64 32`);
   * it is mapped to 32 bytes with HKDF-SHA256, which does NOT slow down guessing.
   * For anything a human chose, use keys.fromPassword().
   */
  secret(from?: string | Buffer): SecretKey {
    if (from === undefined) return secretOf(randomBytes(32))
    if (Buffer.isBuffer(from)) {
      if (from.length !== 32) throw new TypeError('Secret buffer must be exactly 32 bytes')
      return secretOf(from)
    }
    if (from.length < 32) throw new TypeError('Secret string must be at least 32 characters')
    return secretOf(Buffer.from(hkdfSync('sha256', from, Buffer.alloc(0), HKDF_INFO, 32)))
  },

  /**
   * Secret key from a human-chosen password, stretched with scrypt (memory-hard).
   * `salt` must be unique per application and stored (it is not secret, >= 16 bytes).
   * Default cost N=2^17, r=8, p=1 (~128 MB, OWASP); every sign/verify reuses the derived key.
   */
  async fromPassword(password: string, salt: string | Buffer, options: { N?: number; r?: number; p?: number } = {}): Promise<SecretKey> {
    if (typeof password !== 'string' || password.length === 0) throw new TypeError('Password must be a non-empty string')
    const s = Buffer.isBuffer(salt) ? salt : Buffer.from(salt, 'utf8')
    if (s.length < 16) throw new TypeError('Salt must be at least 16 bytes')
    const { N = 2 ** 17, r = 8, p = 1 } = options
    const bytes = await new Promise<Buffer>((res, rej) =>
      scrypt(password.normalize('NFKC'), s, 32, { N, r, p, maxmem: 256 * N * r + 32 * 1024 * 1024 }, (e, k) => (e ? rej(e) : res(k))))
    return secretOf(bytes)
  },

  /** Signing key pair: Ed25519 (default, ~0.3 KB tokens) or 'pq' ML-DSA-65 (post-quantum, ~4.5 KB tokens) */
  async pair(kind: 'ed25519' | 'pq' = 'ed25519'): Promise<{ privateKey: PrivateKey; publicKey: PublicKey }> {
    const kp = kind === 'pq' ? await MLDSA65.generateKeyPair() : await Ed25519.generateKeyPair()
    return {
      privateKey: make<PrivateKey>({ type: 'private', kind }, kp.privateKey),
      publicKey: make<PublicKey>({ type: 'public', kind }, kp.publicKey),
    }
  },

  /** Public key for a private key */
  publicOf(key: PrivateKey): PublicKey {
    const raw = rawBytes(key)
    const bytes = key.kind === 'pq' ? MLDSA65.getPublicKeyFromPrivate(raw) : Ed25519.getPublicKeyFromPrivate(raw)
    return make<PublicKey>({ type: 'public', kind: key.kind }, bytes)
  },

  /** Serialize a key to a prefixed string (store in env / secret manager) */
  export(key: AnyKey): string {
    const p = key.type === 'secret' ? PREFIX.secret : PREFIX[`${key.type}.${key.kind}`]
    return p + base64UrlEncode(rawBytes(key))
  },

  /** JSON body for a key set endpoint: serve it at a URL and point remoteKeys() at it. Public keys only, newest first; an empty list withdraws every key. */
  toKeySet(list: readonly PublicKey[]): { keys: string[] } {
    if (list.some((k) => k?.type !== 'public')) throw new TypeError('toKeySet() takes public keys only') // [] withdraws every key
    return { keys: list.map((k) => keys.export(k)) }
  },

  /** Parse a string produced by keys.export() */
  import(str: string): AnyKey {
    for (const [tag, p] of Object.entries(PREFIX)) {
      if (!str.startsWith(p)) continue
      const bytes = base64UrlDecode(str.slice(p.length))
      if (tag === 'secret') return keys.secret(bytes)
      const [type, kind] = tag.split('.') as ['private' | 'public', 'ed25519' | 'pq']
      const expected = kind === 'pq' ? (type === 'private' ? 32 : 1952) : 32
      if (bytes.length !== expected) throw new TypeError(`Invalid ${kind} ${type} key length`)
      return type === 'private' ? make<PrivateKey>({ type, kind }, bytes) : make<PublicKey>({ type, kind }, bytes)
    }
    throw new TypeError('Unknown key format')
  },
}

/** Create a token. Default expiry: 1 hour. */
/**
 * Global settings. `threads` (default true): run Ed25519 / ML-DSA-65 sign and verify on
 * libuv's thread pool, so concurrent calls use several cores and never block the event loop.
 * Pool size is UV_THREADPOOL_SIZE (default 4). Set false for lowest single-call latency.
 */
export function configure(options: { threads?: boolean }): void {
  if (options.threads !== undefined) settings.threads = !!options.threads
}

export async function sign<T extends Record<string, unknown>>(payload: T, key: SigningKey, options: SignOptions = {}): Promise<string> {
  if (!key || (key.type !== 'secret' && key.type !== 'private')) throw new TypeError('sign() needs a secret or private key')
  const { token } = await Token.create<T>({
    format: options.format ?? 'binary',
    algorithm: ALG[kindOf(key)],
    payload,
    expiresIn: options.expiresIn ?? '1h',
    notBefore: options.notBefore,
    issuedAt: true,
    issuer: options.issuer,
    audience: options.audience,
    subject: options.subject,
    tokenId: options.jti === false ? undefined : (options.jti ?? randomUUID),
    maxTokenLength: options.maxTokenLength,
    ...(key.type === 'secret' ? { secret: prepared(key) } : { privateKey: prepared(key) }),
  })
  return token
}

/** One key, or several tried in order (key rotation: put the current key first). */
export type VerifyingKeys = VerifyingKey | readonly VerifyingKey[] | KeyProvider<VerifyingKey>

/** Errors that mean "not this key"; anything else (expired, wrong audience…) is final. */
const WRONG_KEY = new Set(['INVALID_SIGNATURE', 'ALGORITHM_MISMATCH'])
const wrongKey = (e: unknown): boolean => e instanceof SealtokError && WRONG_KEY.has(e.code)

/**
 * Public keys fetched from a URL serving `{ "keys": [...] }` (see keys.toKeySet), cached for `ttl` seconds.
 * Pass the result to verify() or the middleware in place of a key.
 */
export function remoteKeys(url: string, options?: KeySetOptions): KeyProvider<VerifyingKey> {
  return createRemoteKeys<VerifyingKey>(url, (s) => keys.import(s) as VerifyingKey, options)
}

function checkKey(key: VerifyingKey): void {
  if (!key || (key.type !== 'secret' && key.type !== 'public')) throw new TypeError('verify() needs a secret or public key')
}

function verifyOne<T>(token: string, key: VerifyingKey, rest: Omit<SealtokVerifyOptions, 'complete'>): Promise<DecodedToken<T>> {
  const kind = kindOf(key)
  return Token.verify<T>(token, {
    ...rest,
    algorithms: kind === 'secret' ? ['v1.local', 'v2.local'] : [ALG[kind]],
    ...(key.type === 'secret' ? { secret: prepared(key) } : { publicKey: prepared(key) }),
  })
}

/**
 * Verify a token and return its payload (or the full decoded token with `complete: true`).
 * Pass a list of keys to rotate: each is tried in order until one matches.
 */
export async function verify<S extends StandardSchemaV1>(token: string, key: VerifyingKeys, options: SealtokVerifyOptions & { schema: S; complete?: false }): Promise<InferOutput<S>>
export async function verify<S extends StandardSchemaV1>(token: string, key: VerifyingKeys, options: SealtokVerifyOptions & { schema: S; complete: true }): Promise<DecodedToken<InferOutput<S>>>
export async function verify<T = Record<string, unknown>>(token: string, key: VerifyingKeys, options?: SealtokVerifyOptions & { complete?: false }): Promise<T>
export async function verify<T = Record<string, unknown>>(token: string, key: VerifyingKeys, options: SealtokVerifyOptions & { complete: true }): Promise<DecodedToken<T>>
export async function verify<T = Record<string, unknown>>(token: string, key: VerifyingKeys, options: SealtokVerifyOptions = {}): Promise<T | DecodedToken<T>> {
  if (isProvider(key)) return withProvider(key, (ks) => (ks.length ? verify<T>(token, ks, options as SealtokVerifyOptions & { complete: true }) : Promise.reject(new InvalidSignatureError())), wrongKey)
  const { complete, ...rest } = options
  let decoded: DecodedToken<T>
  if (Array.isArray(key)) {
    if (!key.length) throw new TypeError('verify() needs at least one key')
    key.forEach(checkKey)
    let i = 0
    for (;;) {
      try {
        decoded = await verifyOne<T>(token, key[i]!, rest)
        break
      } catch (e) {
        if (++i === key.length || !(e instanceof SealtokError && WRONG_KEY.has(e.code))) throw e
      }
    }
  } else {
    checkKey(key as VerifyingKey)
    decoded = await verifyOne<T>(token, key as VerifyingKey, rest)
  }
  if (rest.schema) decoded.payload.data = (await applySchema(rest.schema, decoded.payload.data)) as T
  return complete ? decoded : (decoded.payload.data as T)
}

/** Read claims WITHOUT verifying (signed tokens only). Never trust the result. */
export function inspect<T = Record<string, unknown>>(token: string): DecodedToken<T> {
  return Token.decode<T>(token)
}
