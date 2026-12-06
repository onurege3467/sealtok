import { describe, it, expect, vi, afterEach } from 'vitest'
import { sign, verify, keys, remoteKeys } from '../src/index.js'
import { authenticate } from '../src/middleware.js'
import * as web from '../src/web.js'

function server(initial: { keys: string[] }) {
  const s = { body: initial as unknown, calls: 0, down: false }
  const fetch = async () => {
    s.calls++
    if (s.down) return { ok: false, status: 503, json: async () => ({}) }
    return { ok: true, status: 200, json: async () => s.body }
  }
  return { s, fetch }
}

describe('remote key sets', async () => {
  afterEach(() => { vi.restoreAllMocks() })
  const a = await keys.pair(), b = await keys.pair()

  it('verifies with fetched keys and caches them', async () => {
    const { s, fetch } = server(keys.toKeySet([a.publicKey]))
    const rk = remoteKeys('https://x/keys', { fetch })
    expect(await verify(await sign({ u: 1 }, a.privateKey), rk)).toEqual({ u: 1 })
    expect(await verify(await sign({ u: 2 }, a.privateKey), rk)).toEqual({ u: 2 })
    expect(s.calls).toBe(1)
  })

  it('refetches once when a token uses a new key (rotation)', async () => {
    const { s, fetch } = server(keys.toKeySet([a.publicKey]))
    const rk = remoteKeys('https://x/keys', { fetch, minRefresh: 0 })
    await verify(await sign({}, a.privateKey), rk)
    const now = Date.now(); vi.spyOn(Date, 'now').mockReturnValue(now + 1) // next millisecond, no sleep
    s.body = keys.toKeySet([b.publicKey, a.publicKey])
    expect(await verify(await sign({ v: 'b' }, b.privateKey), rk)).toEqual({ v: 'b' })
    expect(s.calls).toBe(2)
  })

  it('unknown key fails without hammering the endpoint', async () => {
    const { s, fetch } = server(keys.toKeySet([a.publicKey]))
    const rk = remoteKeys('https://x/keys', { fetch })
    const t = await sign({}, b.privateKey)
    for (let i = 0; i < 5; i++) await expect(verify(t, rk)).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
    expect(s.calls).toBe(1) // minRefresh (30 s) not reached
  })

  it('keeps the last good set while the endpoint is down', async () => {
    const { s, fetch } = server(keys.toKeySet([a.publicKey]))
    const rk = remoteKeys('https://x/keys', { fetch, ttl: 0 })
    await verify(await sign({}, a.privateKey), rk)
    s.down = true
    expect(await verify(await sign({ ok: 1 }, a.privateKey), rk)).toEqual({ ok: 1 })
  })

  it('fails clearly with no set at all, or a bad one', async () => {
    const down = server({ keys: [] }); down.s.down = true
    await expect(verify(await sign({}, a.privateKey), remoteKeys('https://x/keys', { fetch: down.fetch }))).rejects.toThrow('HTTP 503')
    const bad = server({ keys: [keys.export(keys.secret())] })
    await expect(verify(await sign({}, a.privateKey), remoteKeys('https://x/keys', { fetch: bad.fetch }))).rejects.toThrow('public keys')
    expect(() => keys.toKeySet([a.privateKey as any])).toThrow(TypeError)
  })

  it('concurrent first requests share one fetch', async () => {
    const { s, fetch } = server(keys.toKeySet([a.publicKey]))
    const rk = remoteKeys('https://x/keys', { fetch })
    const t = await sign({}, a.privateKey)
    await Promise.all([verify(t, rk), verify(t, rk), verify(t, rk)])
    expect(s.calls).toBe(1)
  })

  it('middleware and web accept a provider; web reads Node key sets', async () => {
    const { fetch } = server(keys.toKeySet([a.publicKey]))
    const t = await sign({ m: 1 }, a.privateKey)
    expect(await authenticate(n => (n === 'authorization' ? `Bearer ${t}` : undefined), remoteKeys('https://x/keys', { fetch }))).toEqual({ m: 1 })
    expect(await web.verify(t, web.remoteKeys('https://x/keys', { fetch }))).toEqual({ m: 1 })
  })

  it('requires https and forbids redirects', async () => {
    expect(() => remoteKeys('http://x/keys')).toThrow('https')
    let init: any
    const rk = remoteKeys('http://localhost/keys', { allowInsecure: true, fetch: async (_u, i) => (init = i, { ok: true, status: 200, json: async () => keys.toKeySet([a.publicKey]) }) })
    await rk.keys()
    expect(init.redirect).toBe('error')
  })

  it('an empty set withdraws every key', async () => {
    const { s, fetch } = server(keys.toKeySet([a.publicKey]))
    const rk = remoteKeys('https://x/keys', { fetch, ttl: 0, minRefresh: 0 })
    await verify(await sign({}, a.privateKey), rk)
    s.body = keys.toKeySet([])
    const now = Date.now(); vi.spyOn(Date, 'now').mockReturnValue(now + 10)
    await expect(verify(await sign({}, a.privateKey), rk)).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
  })

  it('failed requests back off for minRefresh, even past the ttl', async () => {
    const { s, fetch } = server(keys.toKeySet([a.publicKey]))
    const rk = remoteKeys('https://x/keys', { fetch, ttl: 0 })
    const t0 = Date.now(), clock = vi.spyOn(Date, 'now').mockReturnValue(t0)
    await rk.keys()
    s.down = true
    clock.mockReturnValue(t0 + 31_000)
    for (let i = 0; i < 5; i++) await rk.keys(true)
    expect(s.calls).toBe(2) // one failed attempt, then quiet until minRefresh passes
    clock.mockReturnValue(t0 + 62_000)
    await rk.keys()
    expect(s.calls).toBe(3)
  })

  it('times out a stalled endpoint and keeps the last good set', async () => {
    let stall = false
    const rk = remoteKeys('https://x/keys', { ttl: 0, minRefresh: 0, timeout: 0.05, fetch: (_u, i) => stall
      ? new Promise((_, rej) => i.signal.addEventListener('abort', () => rej(new Error('aborted'))))
      : Promise.resolve({ ok: true, status: 200, json: async () => keys.toKeySet([a.publicKey]) }) })
    const first = await rk.keys()
    stall = true
    const now = Date.now(); vi.spyOn(Date, 'now').mockReturnValue(now + 10)
    expect(await rk.keys()).toBe(first)
    const none = remoteKeys('https://x/keys', { timeout: 0.05, fetch: () => new Promise(() => {}) })
    await expect(none.keys()).rejects.toThrow('timed out')
  })

  it('a fetch that throws synchronously does not wedge the provider', async () => {
    let fail = true
    const rk = remoteKeys('https://x/keys', { minRefresh: 0, fetch: () => { if (fail) throw new Error('boom'); return Promise.resolve({ ok: true, status: 200, json: async () => keys.toKeySet([a.publicKey]) }) } })
    await expect(rk.keys()).rejects.toThrow('boom')
    fail = false
    const now = Date.now(); vi.spyOn(Date, 'now').mockReturnValue(now + 1)
    expect(await rk.keys()).toHaveLength(1)
  })
})
