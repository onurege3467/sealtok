/**
 * Access + refresh token pairs with rotation and reuse detection.
 * Each refresh token works once; using one twice revokes the whole session.
 */

import { randomUUID } from 'node:crypto'
import { sign, verify, keys, type SigningKey, type VerifyingKeys, type SignOptions } from './sealtok.js'
import { TokenRevokedError, TokenReusedError, type TimeValue } from './types/index.js'
import type { RevocationStore } from './revocation/types.js'

const REFRESH_AUD = 'sealtok:refresh'

export interface SessionOptions {
  /** Signs both tokens */
  key: SigningKey
  /** Store that remembers used refresh tokens and revoked sessions (use SQLite or Redis across servers) */
  store: RevocationStore
  /** Keys accepted when verifying; defaults to the signing key (or its public key). A list enables rotation. */
  verifyKey?: VerifyingKeys
  /** Access token lifetime (default '15m') */
  accessTtl?: TimeValue
  /** Refresh token lifetime (default '30d') */
  refreshTtl?: TimeValue
  issuer?: string
  /** Audience of access tokens */
  audience?: string
  format?: SignOptions['format']
}

export interface TokenPair {
  access: string
  refresh: string
  sessionId: string
}

export interface Sessions {
  /** Start a session: the payload goes into every access token of it, with `sid` added */
  issue(payload: Record<string, unknown>, options?: { subject?: string; sessionId?: string }): Promise<TokenPair>
  /** Trade a refresh token for a new pair. Throws TokenReusedError (and revokes the session) on reuse. */
  refresh(refreshToken: string): Promise<TokenPair>
  /** Verify an access token, including the session revocation check */
  verify<T = Record<string, unknown>>(accessToken: string): Promise<T & { sid: string }>
  /** Log a session out everywhere: its access and refresh tokens stop working */
  revoke(sessionId: string, reason?: string): Promise<void>
}

export function createSessions(options: SessionOptions): Sessions {
  const { key, store, accessTtl = '15m', refreshTtl = '30d', issuer, audience, format } = options
  if (!store) throw new TypeError('createSessions() needs a revocation store')
  const vk: VerifyingKeys = options.verifyKey ?? (key.type === 'private' ? keys.publicOf(key) : key)
  const base = { issuer, format }

  async function pair(data: Record<string, unknown>, sid: string, subject?: string): Promise<TokenPair> {
    const [access, refresh] = await Promise.all([
      sign({ ...data, sid }, key, { ...base, subject, audience, expiresIn: accessTtl, jti: randomUUID() }),
      sign({ sid, d: data }, key, { ...base, subject, audience: REFRESH_AUD, expiresIn: refreshTtl, jti: randomUUID() }),
    ])
    return { access, refresh, sessionId: sid }
  }

  return {
    issue(payload, opts = {}) {
      return pair(payload, opts.sessionId ?? randomUUID(), opts.subject)
    },

    async refresh(token) {
      const t = await verify<{ sid: string; d: Record<string, unknown> }>(token, vk, { audience: REFRESH_AUD, issuer, complete: true })
      const { sid, d } = t.payload.data!
      const { jti, exp, sub } = t.payload
      if (await store.isSessionRevoked(sid)) throw new TokenRevokedError(jti!, new Date(), 'session revoked', 'session')
      if (!(await store.consume(jti!, exp!, sid))) {
        await store.revokeSession(sid, 'refresh token reused')
        throw new TokenReusedError(sid)
      }
      return pair(d, sid, sub)
    },

    async verify<T>(token: string) {
      const t = await verify<T & { sid: string }>(token, vk, { issuer, audience, complete: true, revocationStore: store })
      const aud = t.payload.aud
      if (aud === REFRESH_AUD || (Array.isArray(aud) && aud.includes(REFRESH_AUD))) throw new TokenRevokedError(t.payload.jti!, new Date(), 'refresh token used as access token')
      return t.payload.data!
    },

    revoke(sessionId, reason) {
      return store.revokeSession(sessionId, reason)
    },
  }
}
