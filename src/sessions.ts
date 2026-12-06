/**
 * Access + refresh token pairs with rotation and reuse detection.
 * Each refresh token works once; using one twice revokes the whole session.
 */

import { randomUUID } from 'node:crypto'
import { sign, verify, keys, type SigningKey, type VerifyingKeys, type SignOptions } from './sealtok.js'
import { TokenRevokedError, TokenReusedError, ClaimError, type TimeValue } from './types/index.js'
import type { RevocationStore } from './revocation/types.js'
import { REFRESH_AUDIENCE } from './types/claims.js'
import { RevocationManager } from './revocation/RevocationManager.js'
import { parseTimeValue } from './utils/index.js'
import type { DecodedToken, IdentifierConfig } from './types/index.js'

const REFRESH_AUD = REFRESH_AUDIENCE
const SESSION_FIELDS = ['sid', 'sessionId', 'session_id', 'session']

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
  const manager = new RevocationManager({ store })
  // A revoked session must stay revoked as long as any of its refresh tokens can still be used
  const ttlS = (store as unknown as { config?: { sessionRevocationTtl?: number } }).config?.sessionRevocationTtl ?? 30 * 86400
  for (const [name, v] of [['refreshTtl', refreshTtl], ['accessTtl', accessTtl]] as const) {
    if (parseTimeValue(v) / 1000 > ttlS) throw new TypeError(`${name} is longer than the store's sessionRevocationTtl (${ttlS} s): a revoked session could come back`)
  }

  async function pair(data: Record<string, unknown>, sid: string, subject?: string): Promise<TokenPair> {
    const [access, refresh] = await Promise.all([
      sign({ ...data, sid }, key, { ...base, subject, audience, expiresIn: accessTtl, jti: randomUUID() }),
      // `a`: the access audience this refresh token may mint, so another Sessions instance sharing the key cannot use it
      sign({ sid, d: data, a: audience ?? null }, key, { ...base, subject, audience: REFRESH_AUD, expiresIn: refreshTtl, jti: randomUUID() }),
    ])
    return { access, refresh, sessionId: sid }
  }

  return {
    async issue(payload, opts = {}) {
      // These names are read as the session id by revocation checks; only the managed `sid` may set it
      const clash = SESSION_FIELDS.find((f) => payload && f in payload)
      if (clash) throw new TypeError(`issue(): payload field "${clash}" is reserved for the session id; use options.sessionId`)
      return pair(payload, opts.sessionId ?? randomUUID(), opts.subject)
    },

    async refresh(token) {
      const t = await verify<{ sid: string; d: Record<string, unknown>; a?: string | null }>(token, vk, { audience: REFRESH_AUD, issuer, complete: true })
      const { sid, d, a } = t.payload.data!
      if ((a ?? null) !== (audience ?? null)) throw new ClaimError('aud', 'Refresh token was issued for another audience')
      const { jti, exp, sub } = t.payload
      // The same user / composite / session checks an access token of this session would get (revokeAllForUser ends refreshes too).
      // The refresh jti is left out: a spent one is reuse, handled below.
      // Shaped like this session's access tokens (their audience, not the refresh one), so composite keys match
      const shadow = { ...t, payload: { ...t.payload, jti: undefined, aud: audience, data: { ...d, sid } } } as DecodedToken
      const idConfig = (store as unknown as { identifierConfig?: IdentifierConfig }).identifierConfig
      const ensureLive = async (): Promise<void> => {
        if ((await store.isSessionRevoked(sid)) || (await manager.checkRevoked(shadow, idConfig))) {
          throw new TokenRevokedError(jti!, new Date(), 'user or session revoked')
        }
      }
      await ensureLive()
      if (!(await store.consume(jti!, exp!, sid))) {
        await store.revokeSession(sid, 'refresh token reused')
        throw new TokenReusedError(sid)
      }
      const next = await pair(d, sid, sub)
      // A logout that landed while we were signing must not hand out a fresh pair
      await ensureLive()
      return next
    },

    async verify<T>(token: string) {
      const t = await verify<T & { sid: string }>(token, vk, { issuer, audience, complete: true, revocationStore: store })
      const aud = t.payload.aud
      if (aud === REFRESH_AUD || (Array.isArray(aud) && aud.includes(REFRESH_AUD))) throw new TokenRevokedError(t.payload.jti!, new Date(), 'refresh token used as access token')
      // Check the managed sid directly, whatever identifier paths the store is configured with
      if (await store.isSessionRevoked(t.payload.data!.sid)) throw new TokenRevokedError(t.payload.jti!, new Date(), 'session revoked', 'session')
      return t.payload.data!
    },

    revoke(sessionId, reason) {
      return store.revokeSession(sessionId, reason)
    },
  }
}
