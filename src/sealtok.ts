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

import { hkdfSync, randomBytes } from 'node:crypto'
import { Token } from './core/Token.js'
import { Ed25519, MLDSA65 } from './algorithms/index.js'
import { base64UrlDecode, base64UrlEncode } from './utils/index.js'
import type { Algorithm, DecodedToken, TimeValue, TokenFormat, VerifyOptions } from './types/index.js'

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
  jti?: string | (() => string)
  format?: TokenFormat
}

export type SealtokVerifyOptions = Omit<VerifyOptions, 'secret' | 'publicKey' | 'algorithms'> & { complete?: boolean }

const HKDF_INFO = Buffer.from('sealtok/v1/secret')
const ALG: Record<KeyKind, Algorithm> = { secret: 'v2.local', ed25519: 'v1.public', pq: 'v3.public' }
const PREFIX = { secret: 'stk_sk_', 'private.ed25519': 'stk_ed_sk_', 'public.ed25519': 'stk_ed_pk_', 'private.pq': 'stk_pq_sk_', 'public.pq': 'stk_pq_pk_' } as const

const freeze = <T extends object>(k: T): T => Object.freeze(k)
const kindOf = (k: AnyKey): KeyKind => (k.type === 'secret' ? 'secret' : k.kind)

export const keys = {
  /**
   * 32-byte symmetric key. Without an argument a random key is generated.
   * A string (>= 32 chars, e.g. from env) is stretched with HKDF-SHA256.
   */
  secret(from?: string | Buffer): SecretKey {
    if (from === undefined) return freeze({ type: 'secret', bytes: randomBytes(32) })
    if (Buffer.isBuffer(from)) {
      if (from.length !== 32) throw new TypeError('Secret buffer must be exactly 32 bytes')
      return freeze({ type: 'secret', bytes: Buffer.from(from) })
    }
    if (from.length < 32) throw new TypeError('Secret string must be at least 32 characters')
    return freeze({ type: 'secret', bytes: Buffer.from(hkdfSync('sha256', from, Buffer.alloc(0), HKDF_INFO, 32)) })
  },

  /** Signing key pair: Ed25519 (default, ~0.3 KB tokens) or 'pq' ML-DSA-65 (post-quantum, ~4.5 KB tokens) */
  async pair(kind: 'ed25519' | 'pq' = 'ed25519'): Promise<{ privateKey: PrivateKey; publicKey: PublicKey }> {
    const kp = kind === 'pq' ? await MLDSA65.generateKeyPair() : await Ed25519.generateKeyPair()
    return {
      privateKey: freeze({ type: 'private', kind, bytes: kp.privateKey }),
      publicKey: freeze({ type: 'public', kind, bytes: kp.publicKey }),
    }
  },

  /** Public key for a private key */
  publicOf(key: PrivateKey): PublicKey {
    const bytes = key.kind === 'pq' ? MLDSA65.getPublicKeyFromPrivate(key.bytes) : Ed25519.getPublicKeyFromPrivate(key.bytes)
    return freeze({ type: 'public', kind: key.kind, bytes })
  },

  /** Serialize a key to a prefixed string (store in env / secret manager) */
  export(key: AnyKey): string {
    const p = key.type === 'secret' ? PREFIX.secret : PREFIX[`${key.type}.${key.kind}`]
    return p + base64UrlEncode(key.bytes)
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
      return freeze({ type, kind, bytes })
    }
    throw new TypeError('Unknown key format')
  },
}

/** Create a token. Default expiry: 1 hour. */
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
    tokenId: options.jti,
    ...(key.type === 'secret' ? { secret: key.bytes } : { privateKey: key.bytes }),
  })
  return token
}

/** Verify a token and return its payload (or the full decoded token with `complete: true`). */
export async function verify<T = Record<string, unknown>>(token: string, key: VerifyingKey, options?: SealtokVerifyOptions & { complete?: false }): Promise<T>
export async function verify<T = Record<string, unknown>>(token: string, key: VerifyingKey, options: SealtokVerifyOptions & { complete: true }): Promise<DecodedToken<T>>
export async function verify<T = Record<string, unknown>>(token: string, key: VerifyingKey, options: SealtokVerifyOptions = {}): Promise<T | DecodedToken<T>> {
  if (!key || (key.type !== 'secret' && key.type !== 'public')) throw new TypeError('verify() needs a secret or public key')
  const { complete, ...rest } = options
  const kind = kindOf(key)
  const decoded = await Token.verify<T>(token, {
    ...rest,
    algorithms: kind === 'secret' ? ['v1.local', 'v2.local'] : [ALG[kind]],
    ...(key.type === 'secret' ? { secret: key.bytes } : { publicKey: key.bytes }),
  })
  return complete ? decoded : (decoded.payload.data as T)
}

/** Read claims WITHOUT verifying (signed tokens only). Never trust the result. */
export function inspect<T = Record<string, unknown>>(token: string): DecodedToken<T> {
  return Token.decode<T>(token)
}
