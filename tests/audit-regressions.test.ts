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
    await mgr.revokeToken(await verify(await sign({}, attacker.privateKey, { jti: '*', subject: 'victim' }), attacker.publicKey, { complete: true }))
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
      await new RevocationManager({ store }).revokeToken(await verify(tok, k, { complete: true }))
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

  it('key bytes cannot be mutated through .bytes', async () => {
    const k = keys.secret()
    const tok = await sign({ a: 1 }, k)
    k.bytes.fill(0)
    expect(await verify(tok, k)).toEqual({ a: 1 })
    const { privateKey, publicKey } = await keys.pair()
    privateKey.bytes.fill(0); publicKey.bytes.fill(0)
    expect(await verify(await sign({ b: 2 }, privateKey), publicKey)).toEqual({ b: 2 })
  })

  it('keys.fromPassword derives a stable scrypt key', async () => {
    const opt = { N: 2 ** 12 }
    const a = await keys.fromPassword('correct horse', 'app-salt-0123456789', opt)
    const b = await keys.fromPassword('correct horse', 'app-salt-0123456789', opt)
    const c = await keys.fromPassword('wrong horse', 'app-salt-0123456789', opt)
    expect(keys.export(a)).toBe(keys.export(b))
    expect(keys.export(a)).not.toBe(keys.export(c))
    await expect(keys.fromPassword('x', 'short')).rejects.toThrow(/Salt/)
  })

  it('binary format carries fields larger than 64 KB', async () => {
    const k = keys.secret(), big = 'x'.repeat(100_000)
    expect(await verify(await sign({ big }, k), k)).toEqual({ big })
    const { privateKey, publicKey } = await keys.pair()
    expect(await verify(await sign({ big }, privateKey, { format: 'protobuf' }), publicKey)).toEqual({ big })
  })

  it('protobuf: truncated or mistyped known fields are rejected', async () => {
    const { ProtobufFormat } = await import('../src/formats/ProtobufFormat.js')
    expect(() => ProtobufFormat.decodePayload(Buffer.from([0x0a, 0x05, 0x61]))).toThrow() // iss length 5, 1 byte present
    expect(() => ProtobufFormat.decodePayload(Buffer.from([0x08, 0x01]))).toThrow()        // iss sent as varint
    expect(() => ProtobufFormat.decodeHeader(Buffer.from([0x08, 0x09]))).toThrow()         // version 9
  })

  it('revokeToken(string) refuses unverified tokens', async () => {
    const real = await keys.pair(), forger = await keys.pair()
    const mgr = new RevocationManager({ store: new MemoryStore({ autoCleanupInterval: 0 }) })
    const forged = await sign({}, forger.privateKey, { jti: 'victim-jti' })
    await expect(mgr.revokeToken(forged)).rejects.toThrow(/verify options/)
    await expect(mgr.revokeToken(forged, undefined, { publicKey: real.publicKey.bytes, algorithms: ['v1.public'] })).rejects.toThrow()
    expect(await mgr.isRevoked('victim-jti')).toBe(false)
    const ok = await sign({}, real.privateKey, { jti: 'mine' })
    await mgr.revokeToken(ok, 'logout', { publicKey: real.publicKey.bytes, algorithms: ['v1.public'] })
    expect(await mgr.isRevoked('mine')).toBe(true)
  })

  for (const [name, mk] of [['memory', () => new MemoryStore({ autoCleanupInterval: 0 })], ['sqlite', () => new SQLiteStore({ memory: true, autoCleanupInterval: 0 } as any)], ['redis', () => new RedisStore({ client: fakeRedis(), autoCleanupInterval: 0 } as any)]] as const) {
    it(`${name}: revokeAllForUser covers old tokens only, and can be undone`, async () => {
      vi.useFakeTimers({ now: 1_800_000_000_000 })
      const k = keys.secret(), store = (mk as any)()
      const old = await sign({ x: 1 }, k, { subject: 'revoked' })
      vi.setSystemTime(1_800_000_001_000)
      await store.revokeAllForUser('revoked')
      await store.cleanup()
      await expect(verify(old, k, { revocationStore: store })).rejects.toBeInstanceOf(TokenRevokedError)
      vi.setSystemTime(1_800_000_002_000)
      const fresh = await sign({ x: 2 }, k, { subject: 'revoked' })
      expect(await verify(fresh, k, { revocationStore: store })).toEqual({ x: 2 })
      await store.unrevokeUser('revoked')
      expect(await verify(old, k, { revocationStore: store })).toEqual({ x: 1 })
      await store.close?.()
    })
  }
})

describe('review 2: limits, store expiry, shared redis, audience', () => {
  it('sign refuses a token verify would reject; anything sign makes, verify accepts', async () => {
    const k = keys.secret()
    await expect(sign({ blob: 'x'.repeat(200_000) }, k)).rejects.toThrow(/maxTokenLength|maxPayloadSize/)
    const t = await sign({ blob: 'x'.repeat(150_000) }, k)
    expect(t.length).toBeLessThanOrEqual(262144)
    expect((await verify<any>(t, k)).blob.length).toBe(150_000)
    await expect(sign({ a: 'x'.repeat(2000) }, k, { maxTokenLength: 1000 })).rejects.toThrow(/maxTokenLength/)
  })

  for (const [name, mk] of [['memory', () => new MemoryStore({ autoCleanupInterval: 0, sessionRevocationTtl: 60 })], ['sqlite', () => new SQLiteStore({ memory: true, autoCleanupInterval: 0, sessionRevocationTtl: 60 } as any)]] as const) {
    it(`${name}: user and session revocations expire and are cleaned up`, async () => {
      vi.useFakeTimers({ now: 1_000_000_000 })
      const s = mk() as any
      await s.revokeAllForUser('u1'); await s.revokeSession('s1')
      expect(await s.isUserRevoked('u1', 1)).toBe(true)
      expect(await s.isSessionRevoked('s1')).toBe(true)
      vi.setSystemTime(1_000_000_000 + 61_000)
      expect(await s.isUserRevoked('u1', 1)).toBe(false)
      expect(await s.isSessionRevoked('s1')).toBe(false)
      expect(await s.cleanup()).toBeGreaterThanOrEqual(2)
      await s.disconnect()
    })
  }

  it('redis: disconnect leaves a client passed in by the app open', async () => {
    const c = fakeRedis(); c.quit = vi.fn(async () => {})
    const s = new RedisStore({ client: c, autoCleanupInterval: 0 } as any)
    await s.isRevoked('x'); await s.disconnect()
    expect(c.quit).not.toHaveBeenCalled()
  })

  it('audience values with NUL are refused; arrays round-trip', async () => {
    const k = keys.secret()
    await expect(sign({}, k, { audience: ['a\0b'] })).rejects.toThrow(/NUL/)
    for (const format of ['binary', 'protobuf'] as const) {
      const t = await sign({}, k, { audience: ['api', 'web'], format })
      expect((await verify<any>(t, k, { complete: true })).payload.aud).toEqual(['api', 'web'])
    }
  })
})

describe('thread pool', () => {
  it('signs and verifies the same way with threads on and off', async () => {
    const { configure } = await import('../src/sealtok.js')
    const { privateKey, publicKey } = await keys.pair()
    for (const threads of [true, false]) {
      configure({ threads })
      const ts = await Promise.all(Array.from({ length: 20 }, (_, i) => sign({ i }, privateKey)))
      const out = await Promise.all(ts.map(t => verify<any>(t, publicKey)))
      expect(out.map(o => o.i)).toEqual([...Array(20).keys()])
      await expect(verify(ts[0].slice(0, -4) + 'AAAA', publicKey)).rejects.toThrow()
    }
    configure({ threads: true })
  })
})
