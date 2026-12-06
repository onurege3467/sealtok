import { describe, it, expect } from 'vitest'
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
    await expect(verify(await sign({}, a.privateKey), remoteKeys('u', { fetch: down.fetch }))).rejects.toThrow('HTTP 503')
    const bad = server({ keys: [keys.export(keys.secret())] })
    await expect(verify(await sign({}, a.privateKey), remoteKeys('u', { fetch: bad.fetch }))).rejects.toThrow('public keys')
    expect(() => keys.toKeySet([a.privateKey as any])).toThrow(TypeError)
  })

  it('concurrent first requests share one fetch', async () => {
    const { s, fetch } = server(keys.toKeySet([a.publicKey]))
    const rk = remoteKeys('u', { fetch })
    const t = await sign({}, a.privateKey)
    await Promise.all([verify(t, rk), verify(t, rk), verify(t, rk)])
    expect(s.calls).toBe(1)
  })

  it('middleware and web accept a provider; web reads Node key sets', async () => {
    const { fetch } = server(keys.toKeySet([a.publicKey]))
    const t = await sign({ m: 1 }, a.privateKey)
    expect(await authenticate(n => (n === 'authorization' ? `Bearer ${t}` : undefined), remoteKeys('u', { fetch }))).toEqual({ m: 1 })
    expect(await web.verify(t, web.remoteKeys('u', { fetch }))).toEqual({ m: 1 })
  })
})
