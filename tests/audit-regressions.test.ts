import { describe, it, expect, vi, afterEach } from 'vitest'
import { sign, verify, inspect, keys } from '../src/sealtok.js'
import { MemoryStore, SQLiteStore, RedisStore, RevocationManager } from '../src/revocation/index.js'
import { TokenRevokedError } from '../src/types/index.js'

afterEach(() => vi.useRealTimers())

// Finite in-memory Redis with TTL, driven by Date.now
function fakeRedis() {
  const kv = new Map<string, { v: any; exp?: number }>()
  const alive = (k: string) => { const e = kv.get(k); if (e?.exp && e.exp <= Date.now()) { kv.delete(k); return undefined } return e }
  const c: any = {
    status: 'ready', connect: async () => {}, quit: async () => {},
    setex: async (k: string, s: number, v: string) => (kv.set(k, { v, exp: Date.now() + s * 1000 }), 'OK'),
    get: async (k: string) => alive(k)?.v ?? null,
    del: async (...ks: string[]) => ks.filter(k => kv.delete(k)).length,
    sadd: async (k: string, ...m: string[]) => { const e = alive(k) ?? { v: new Set() }; m.forEach(x => e.v.add(x)); kv.set(k, e); return m.length },
    smembers: async (k: string) => [...(alive(k)?.v ?? [])],
    srem: async (k: string, ...m: string[]) => m.filter(x => alive(k)?.v.delete(x)).length,
    sismember: async (k: string, m: string) => (alive(k)?.v.has(m) ? 1 : 0),
    expire: async (k: string, s: number) => { const e = alive(k); if (e) e.exp = Date.now() + s * 1000; return e ? 1 : 0 },
    ttl: async (k: string) => { const e = alive(k); return e ? (e.exp ? Math.ceil((e.exp - Date.now()) / 1000) : -1) : -2 },
    scan: async () => ['0', []],
    hset: async () => 1, hmset: async () => 'OK', hgetall: async () => ({}), hexists: async () => 0,
  }
  c.pipeline = () => { const ops: any[] = []; const p: any = new Proxy({}, { get: (_, n) => n === 'exec' ? async () => { for (const [m, a] of ops) await c[m](...a); return [] } : (...a: any[]) => (ops.push([n, a]), p) }); return p }
  return c
}

describe('audit regressions', () => {
  it('protobuf: negative varint length throws instead of looping', () => {
    // pre-fix this never returned (event-loop hang); a regression makes the test time out
    expect(() => inspect('AQICAAZ6-v___w8.c2ln')).toThrow()
  })

  it("MemoryStore: jti '*' does not revoke the whole user", async () => {
    const store = new MemoryStore({ autoCleanupInterval: 0 })
    const mgr = new RevocationManager({ store })
    const attacker = await keys.pair()
    await mgr.revokeToken(await sign({}, attacker.privateKey, { jti: '*', subject: 'victim' }))
    expect(await store.isUserRevoked('victim')).toBe(false)
    await store.revokeAllForUser('victim')
    vi.useFakeTimers({ now: Date.now() + 10 * 86400e3 })
    await store.cleanup()
    expect(await store.isUserRevoked('victim')).toBe(true)
    await store.close?.()
  })

  for (const [name, mk] of [['memory', () => new MemoryStore({ autoCleanupInterval: 0 })], ['sqlite', () => new SQLiteStore({ memory: true, autoCleanupInterval: 0 } as any)], ['redis', () => new RedisStore({ client: fakeRedis(), autoCleanupInterval: 0 } as any)]] as const) {
    it(`${name}: revoked token stays revoked within clockTolerance after exp`, async () => {
      vi.useFakeTimers({ now: 1_800_000_000_000 })
      const { privateKey, publicKey: k } = await keys.pair(), store = (mk as any)()
      const tok = await sign({ u: 1 }, privateKey, { expiresIn: '60s', jti: 'j1' })
      await new RevocationManager({ store }).revokeToken(tok)
      for (const dt of [60, 61, 200]) {
        vi.setSystemTime(1_800_000_000_000 + dt * 1000)
        await expect(verify(tok, k, { revocationStore: store, clockTolerance: 250 })).rejects.toBeInstanceOf(TokenRevokedError)
      }
      await store.close?.()
    })
  }

  it('redis: session revocation outlives 24h', async () => {
    vi.useFakeTimers({ now: 1_800_000_000_000 })
    const k = keys.secret(), store = new RedisStore({ client: fakeRedis(), autoCleanupInterval: 0 } as any)
    const tok = await sign({ sessionId: 'sess-B' }, k, { expiresIn: '7d' })
    await store.revokeSession('sess-B')
    vi.setSystemTime(1_800_000_000_000 + 86401e3)
    await expect(verify(tok, k, { revocationStore: store })).rejects.toBeInstanceOf(TokenRevokedError)
  })
})
