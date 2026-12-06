import { describe, it, expect } from 'vitest'
import { createSessions, keys, sign, verify, MemoryStore, SQLiteStore, RedisStore, TokenReusedError } from '../src/index.js'
import { fakeRedis } from './fake-redis.js'

const secret = keys.secret()
const ed = await keys.pair('ed25519')
const stores = {
  memory: () => new MemoryStore({ autoCleanupInterval: 0 }),
  sqlite: () => new SQLiteStore({ memory: true, autoCleanupInterval: 0 }),
  redis: () => new RedisStore({ client: fakeRedis(), autoCleanupInterval: 0 }),
}

describe.each(Object.entries(stores))('sessions (%s)', (_, mk) => {
  it.each([['secret', secret], ['ed25519', ed.privateKey]] as const)('issue, verify, refresh with %s', async (_k, key) => {
    const s = createSessions({ key, store: mk() })
    const p = await s.issue({ userId: 7 }, { subject: 'u7' })
    expect(await s.verify(p.access)).toEqual({ userId: 7, sid: p.sessionId })
    const p2 = await s.refresh(p.refresh)
    expect(p2.sessionId).toBe(p.sessionId)
    expect(p2.refresh).not.toBe(p.refresh)
    const full = await verify(p2.access, key.type === 'secret' ? key : ed.publicKey, { complete: true })
    expect(full.payload.sub).toBe('u7')
    expect(await s.verify(p2.access)).toEqual({ userId: 7, sid: p.sessionId })
  })

  it('reuse of a refresh token revokes the session', async () => {
    const s = createSessions({ key: secret, store: mk() })
    const p = await s.issue({ u: 1 })
    const p2 = await s.refresh(p.refresh)
    await expect(s.refresh(p.refresh)).rejects.toBeInstanceOf(TokenReusedError)
    await expect(s.refresh(p2.refresh)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' })
    await expect(s.verify(p2.access)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' })
  })

  it('concurrent refresh with one token: one consume wins, reuse is detected, the session ends', async () => {
    const s = createSessions({ key: secret, store: mk() })
    const p = await s.issue({ u: 1 })
    const r = await Promise.allSettled([s.refresh(p.refresh), s.refresh(p.refresh), s.refresh(p.refresh)])
    const errs = r.map(x => (x.status === 'rejected' ? (x.reason as any).code : 'ok'))
    expect(errs.filter(c => c === 'TOKEN_REUSED').length).toBeGreaterThanOrEqual(1) // a losing call saw reuse
    expect(errs.filter(c => c === 'ok').length).toBeLessThanOrEqual(1)              // at most one call got a pair
    await expect(s.verify(p.access)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' })
  })

  it('revoke() logs the session out', async () => {
    const s = createSessions({ key: secret, store: mk() })
    const p = await s.issue({ u: 1 })
    await s.revoke(p.sessionId)
    await expect(s.verify(p.access)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' })
    await expect(s.refresh(p.refresh)).rejects.toMatchObject({ code: 'TOKEN_REVOKED' })
  })

  it('token types cannot be swapped', async () => {
    const s = createSessions({ key: secret, store: mk() })
    const p = await s.issue({ u: 1 })
    await expect(s.verify(p.refresh)).rejects.toThrow()
    await expect(s.refresh(p.access)).rejects.toThrow()
    await expect(s.refresh(await sign({ sid: 'x', d: {} }, secret))).rejects.toThrow()
  })

  it('other sessions are untouched', async () => {
    const s = createSessions({ key: secret, store: mk() })
    const a = await s.issue({ u: 1 }), b = await s.issue({ u: 2 })
    await s.revoke(a.sessionId)
    expect(await s.verify(b.access)).toMatchObject({ u: 2 })
  })
})

it('expired refresh token is rejected', async () => {
  const s = createSessions({ key: secret, store: stores.memory(), refreshTtl: -60 })
  const p = await s.issue({})
  await expect(s.refresh(p.refresh)).rejects.toMatchObject({ code: 'TOKEN_EXPIRED' })
})
