// Regressions for the CodeRabbit review of PR #16
import { describe, it, expect, vi, afterEach } from 'vitest'
import { sign, verify, keys, createSessions, MemoryStore, SQLiteStore, RevocationManager } from '../src/index.js'
import { authenticate } from '../src/middleware.js'
import * as web from '../src/web.js'

afterEach(() => { vi.restoreAllMocks() })
const k = keys.secret()

describe('sessions', () => {
  it('revokeAllForUser also stops refreshes', async () => {
    const store = new MemoryStore({ autoCleanupInterval: 0 })
    const s = createSessions({ key: k, store })
    const p = await s.issue({ userId: 'u1' }, { subject: 'u1' })
    await new RevocationManager({ store }).revokeUser('u1')
    await expect(s.refresh(p.refresh)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' })
  })

  it('payload cannot carry its own session id', async () => {
    const s = createSessions({ key: k, store: new MemoryStore({ autoCleanupInterval: 0 }) })
    for (const f of ['sid', 'sessionId', 'session_id', 'session']) await expect(s.issue({ [f]: 'other' })).rejects.toThrow(TypeError)
  })

  it('refresh tokens are refused by plain verify and the middleware', async () => {
    const s = createSessions({ key: k, store: new MemoryStore({ autoCleanupInterval: 0 }) })
    const { refresh } = await s.issue({ u: 1 })
    await expect(verify(refresh, k)).rejects.toMatchObject({ code: 'INVALID_CLAIM' })
    await expect(authenticate(n => (n === 'authorization' ? `Bearer ${refresh}` : undefined), k)).rejects.toMatchObject({ status: 401 })
    await expect(web.verify(refresh, await web.keys.import(keys.export(k)) as web.SecretKey)).rejects.toMatchObject({ code: 'INVALID_CLAIM' })
  })

  it('refreshTtl longer than the store remembers revocations is refused', () => {
    expect(() => createSessions({ key: k, store: new MemoryStore({ autoCleanupInterval: 0, sessionRevocationTtl: 3600 }), refreshTtl: '2h' })).toThrow(TypeError)
  })

  it('custom store with the default consume: concurrent redemption has one winner', async () => {
    class Slow extends MemoryStore {
      override consume(jti: string, exp: number, sid?: string) { return (Object.getPrototypeOf(MemoryStore.prototype) as any).consume.call(this, jti, exp, sid) }
      override async isRevoked(jti: string) { await new Promise(r => setTimeout(r, 5)); return super.isRevoked(jti) }
    }
    const store = new Slow({ autoCleanupInterval: 0 })
    const r = await Promise.all([store.consume('j', 2e9), store.consume('j', 2e9), store.consume('j', 2e9)])
    expect(r.filter(Boolean)).toHaveLength(1)
  })

  it('SQLite cleanup keeps a session revoked after its spent refresh token expires', async () => {
    const store = new SQLiteStore({ memory: true, autoCleanupInterval: 0, expiryGraceSeconds: 0 })
    const t0 = Date.now(), clock = vi.spyOn(Date, 'now').mockReturnValue(t0)
    await store.consume('old', Math.floor(t0 / 1000) + 60, 'S')   // still valid
    await store.revokeSession('S')                                // marker links to jti 'old'
    clock.mockReturnValue(t0 + 3600_000)                          // token expired, session TTL (30 d) not
    await store.cleanup()
    expect(await store.isSessionRevoked('S')).toBe(true)
    await store.disconnect()
  })
})

describe('second review', () => {
  it('SQLite and Redis keep the base defaults', async () => {
    const { RedisStore } = await import('../src/index.js')
    const { fakeRedis } = await import('./fake-redis.js')
    expect(() => createSessions({ key: k, store: new SQLiteStore({ memory: true, autoCleanupInterval: 0 }), refreshTtl: '31d' })).toThrow(TypeError)
    expect(() => createSessions({ key: k, store: new SQLiteStore({ memory: true, autoCleanupInterval: 0 }), accessTtl: '31d' })).toThrow(TypeError)
    const client = fakeRedis(); const seen: unknown[] = []
    const setex = client.setex; client.setex = (key: string, t: unknown, v: string) => (seen.push(t), setex(key, t, v))
    const redis = new RedisStore({ client, autoCleanupInterval: 0 })
    await redis.revokeSession('S'); await redis.revokeAllForUser('u')
    expect(seen.length).toBeGreaterThan(0)
    for (const t of seen) expect(Number.isInteger(t) && (t as number) > 0).toBe(true)
    expect(await redis.isSessionRevoked('S')).toBe(true)
  })

  it('a store failure during consume is not reported as reuse', async () => {
    class Flaky extends MemoryStore {
      override consume(jti: string, exp: number, sid?: string) { return (Object.getPrototypeOf(MemoryStore.prototype) as any).consume.call(this, jti, exp, sid) }
      override async isRevoked(): Promise<boolean> { await new Promise(r => setTimeout(r, 5)); throw new Error('store down') }
    }
    const st = new Flaky({ autoCleanupInterval: 0 })
    const r = await Promise.allSettled([st.consume('j', 2e9), st.consume('j', 2e9)])
    expect(r.map(x => x.status)).toEqual(['rejected', 'rejected'])
  })

  it('an expired key set is refetched at ttl even when minRefresh is longer', async () => {
    const { remoteKeys } = await import('../src/index.js')
    const pair = await keys.pair(); let calls = 0
    const rk = remoteKeys('https://x/k', { ttl: 5, minRefresh: 30, fetch: async () => (calls++, { ok: true, status: 200, json: async () => keys.toKeySet([pair.publicKey]) }) })
    const t0 = Date.now(), clock = vi.spyOn(Date, 'now').mockReturnValue(t0)
    await rk.keys()
    clock.mockReturnValue(t0 + 6000)
    await rk.keys()
    expect(calls).toBe(2)
  })
})

describe('verify', () => {
  it('maxAge: 0 is a real limit', async () => {
    const t = await sign({}, k)
    const now = Date.now(); vi.spyOn(Date, 'now').mockReturnValue(now + 2000)
    await expect(verify(t, k, { maxAge: 0 })).rejects.toMatchObject({ code: 'TOKEN_EXPIRED' })
  })
  it('too-short ciphertext is malformed, not a bad signature', async () => {
    await expect(verify('AgEB.', k)).rejects.toMatchObject({ code: 'MALFORMED_TOKEN' })
    await expect(verify('AgEB.AAAA', k)).rejects.toMatchObject({ code: 'MALFORMED_TOKEN' })
  })
})

describe('web', () => {
  it('keeps a leading BOM in claims, like Node', async () => {
    const wk = await web.keys.import(keys.export(k)) as web.SecretKey
    const t = await sign({}, k, { audience: '﻿api' })
    await expect(web.verify(t, wk, { audience: 'api' })).rejects.toMatchObject({ code: 'INVALID_CLAIM' })
    expect((await web.verify(t, wk, { audience: '﻿api', complete: true })).payload.aud).toBe('﻿api')
  })
  it('refuses timestamps outside 32 bits instead of wrapping', async () => {
    await expect(web.sign({}, await web.keys.secret(), { expiresIn: -2_000_000_000 })).rejects.toThrow('range')
  })
  it('owns its key bytes', async () => {
    const buf = Buffer.alloc(32, 7)
    const wk = await web.keys.secret(buf)
    const before = web.keys.export(wk)
    buf.fill(0)
    expect(web.keys.export(wk)).toBe(before)
  })
  it('complete results carry the signature segment', async () => {
    const p = await web.keys.pair()
    const t = await web.sign({}, p.privateKey)
    const d = await web.verify(t, p.publicKey, { complete: true })
    expect(Buffer.from(d.signature).toString('base64url')).toBe(t.split('.')[1])
  })
})

describe('third review', () => {
  it('a logout during refresh signing returns no new pair', async () => {
    const store = new MemoryStore({ autoCleanupInterval: 0 })
    const s = createSessions({ key: k, store })
    const p = await s.issue({ u: 1 })
    const consume = store.consume.bind(store)
    store.consume = async (...a: Parameters<typeof consume>) => { const r = await consume(...a); await store.revokeSession(p.sessionId); return r }
    await expect(s.refresh(p.refresh)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' })
  })
})

describe('fourth review', () => {
  it('custom store with the default consume: a refreshed pair stays valid', async () => {
    class Custom extends MemoryStore {
      override consume(jti: string, exp: number, sid?: string) { return (Object.getPrototypeOf(MemoryStore.prototype) as any).consume.call(this, jti, exp, sid) }
    }
    const s = createSessions({ key: k, store: new Custom({ autoCleanupInterval: 0 }) })
    const p2 = await s.refresh((await s.issue({ u: 1 })).refresh)
    expect(await s.verify(p2.access)).toMatchObject({ u: 1 })
    expect(await s.refresh(p2.refresh)).toHaveProperty('access')
  })

  it('Redis: revoking one token never shortens a session marker', async () => {
    const { RedisStore } = await import('../src/index.js')
    const { fakeRedis } = await import('./fake-redis.js')
    const client = fakeRedis(); const ttls: number[] = []
    const setex = client.setex; client.setex = (key: string, t: number, v: string) => (key.includes('session') && ttls.push(t), setex(key, t, v))
    const redis = new RedisStore({ client, autoCleanupInterval: 0 })
    await redis.revoke({ jti: 'j', sessionId: 'S', exp: Math.floor(Date.now() / 1000) + 10, revokedAt: Math.floor(Date.now() / 1000) })
    expect(Math.min(...ttls)).toBeGreaterThanOrEqual(30 * 86400)
  })

  it('a refresh token only works on the Sessions instance (audience) that issued it', async () => {
    const store = new MemoryStore({ autoCleanupInterval: 0 })
    const a = createSessions({ key: k, store, audience: 'app-a' })
    const b = createSessions({ key: k, store, audience: 'app-b' })
    const p = await a.issue({ u: 1 })
    await expect(b.refresh(p.refresh)).rejects.toMatchObject({ code: 'INVALID_CLAIM' })
    expect(await a.refresh(p.refresh)).toHaveProperty('access')
  })
})

describe('fifth review', () => {
  it('refresh checks the same composite key as the access token (audience included)', async () => {
    const store = new MemoryStore({ autoCleanupInterval: 0, identifierConfig: { compositeKey: { fields: ['aud', 'data.tenant'], separator: ':' } } })
    const s = createSessions({ key: k, store, audience: 'api' })
    const p = await s.issue({ tenant: 't1' })
    await store.revokeByCompositeKey('api:t1', { aud: 'api', 'data.tenant': 't1' }, Math.floor(Date.now() / 1000) + 3600, 'tenant blocked') // composite only, not the session
    await expect(s.verify(p.access)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' })
    await expect(s.refresh(p.refresh)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' })
  })
})
