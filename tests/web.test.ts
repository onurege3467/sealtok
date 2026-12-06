import { describe, it, expect } from 'vitest'
import * as node from '../src/index.js'
import * as web from '../src/web.js'

const STR = 'x'.repeat(40) + '-a-high-entropy-secret-string'
const data = { userId: 42, roles: ['admin'], name: 'Ünïcødé ✓', big: 'z'.repeat(70_000) }
const opts = { issuer: 'api', audience: ['a', 'b'], subject: 's1', jti: 'j1', notBefore: -5, expiresIn: '10m' }

describe('sealtok/web', () => {
  it('derives the same secret from a string as Node', async () => {
    expect(web.keys.export(await web.keys.secret(STR))).toBe(node.keys.export(node.keys.secret(STR)))
  })

  it('secret: node → web and web → node', async () => {
    const nk = node.keys.secret(STR), wk = await web.keys.secret(STR)
    expect(await web.verify(await node.sign(data, nk, opts), wk, { issuer: 'api', audience: 'b' })).toEqual(data)
    const full = await node.verify(await web.sign(data, wk, opts), nk, { complete: true, audience: 'a' })
    expect(full.payload).toMatchObject({ iss: 'api', sub: 's1', aud: ['a', 'b'], jti: 'j1', data })
  })

  it('ed25519: keys exported by one side work on the other', async () => {
    const n = await node.keys.pair()
    const wPriv = (await web.keys.import(node.keys.export(n.privateKey))) as web.PrivateKey
    const wPub = (await web.keys.import(node.keys.export(n.publicKey))) as web.PublicKey
    expect(await node.verify(await web.sign(data, wPriv, opts), n.publicKey)).toEqual(data)
    expect(await web.verify(await node.sign(data, n.privateKey, opts), wPub)).toEqual(data)

    const w = await web.keys.pair()
    const nPub = node.keys.import(web.keys.export(w.publicKey)) as node.PublicKey
    expect(await node.verify(await web.sign({ a: 1 }, w.privateKey), nPub)).toEqual({ a: 1 })
    expect(node.keys.publicOf(node.keys.import(web.keys.export(w.privateKey)) as node.PrivateKey).bytes).toEqual(Buffer.from(w.publicKey.bytes))
  })

  it('inspect matches Node', async () => {
    const n = await node.keys.pair()
    const t = await web.sign({ a: 1 }, (await web.keys.import(node.keys.export(n.privateKey))) as web.PrivateKey, { subject: 'x' })
    expect(web.inspect(t).payload).toEqual(node.inspect(t).payload)
    await expect(async () => web.inspect(await web.sign({}, await web.keys.secret()))).rejects.toThrow('encrypted')
  })

  it('error codes match Node', async () => {
    const k = await web.keys.secret(), other = await web.keys.secret()
    const w = await web.keys.pair()
    const cases: [() => Promise<unknown>, string][] = [
      [async () => web.verify(await web.sign({}, k), other), 'INVALID_SIGNATURE'],
      [async () => web.verify(await web.sign({}, k, { expiresIn: -60 }), k), 'TOKEN_EXPIRED'],
      [async () => web.verify(await web.sign({}, k, { notBefore: 600 }), k), 'TOKEN_NOT_BEFORE'],
      [async () => web.verify(await web.sign({}, k, { audience: 'a' }), k, { audience: 'b' }), 'INVALID_CLAIM'],
      [async () => web.verify(await web.sign({}, k, { issuer: 'a' }), k, { issuer: 'b' }), 'INVALID_CLAIM'],
      [async () => web.verify(await web.sign({}, w.privateKey), k), 'ALGORITHM_MISMATCH'],
      [async () => web.verify((await web.sign({}, w.privateKey)).replace(/\.(.)/, (_, c) => '.' + (c === 'A' ? 'B' : 'A')), w.publicKey), 'INVALID_SIGNATURE'],
      [async () => web.verify('nope', k), 'MALFORMED_TOKEN'],
      [async () => web.verify('a.b.c', k), 'MALFORMED_TOKEN'],
      [async () => web.verify('!!.@@', k), 'MALFORMED_TOKEN'],
      [async () => web.verify(await node.sign({}, node.keys.secret(), { format: 'protobuf' }), k), 'MALFORMED_TOKEN'],
    ]
    for (const [p, code] of cases) await expect(p()).rejects.toMatchObject({ code })
  })

  it('tampering a sealed token fails', async () => {
    const k = await web.keys.secret()
    const t = await web.sign({ admin: false }, k)
    const [h, b] = t.split('.')
    const flipped = b!.slice(0, 20) + (b![20] === 'A' ? 'B' : 'A') + b!.slice(21)
    await expect(web.verify(`${h}.${flipped}`, k)).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
  })

  it('key rotation with lists', async () => {
    const a = await web.keys.secret(), b = await web.keys.secret()
    expect(await web.verify(await web.sign({ v: 1 }, a), [b, a])).toEqual({ v: 1 })
    await expect(web.verify(await web.sign({ v: 1 }, a, { expiresIn: -60 }), [b, a])).rejects.toMatchObject({ code: 'TOKEN_EXPIRED' })
    await expect(web.verify('x', [])).rejects.toThrow(TypeError)
  })

  it('rejects ML-DSA keys and wrong key roles', async () => {
    await expect(web.keys.import('stk_pq_pk_AAAA')).rejects.toThrow('Node entry')
    const w = await web.keys.pair()
    await expect(web.sign({}, w.publicKey as any)).rejects.toThrow(TypeError)
    await expect(web.verify('a.b', w.privateKey as any)).rejects.toThrow(TypeError)
  })
})

describe('sealtok/web middleware', async () => {
  const { Hono } = await import('hono')
  it('honoAuth and withAuth with web keys, tokens from Node', async () => {
    const k = await web.keys.secret(STR)
    const app = new Hono()
    app.use('/api/*', web.honoAuth<{ role: string }>(k, { authorize: a => a.role === 'admin' }))
    app.get('/api/me', c => c.json(c.get('auth' as never)))
    const admin = await node.sign({ role: 'admin' }, node.keys.secret(STR))
    const user = await web.sign({ role: 'user' }, k)
    expect(await (await app.request('/api/me', { headers: { authorization: `Bearer ${admin}` } })).json()).toEqual({ role: 'admin' })
    expect((await app.request('/api/me', { headers: { authorization: `Bearer ${user}` } })).status).toBe(403)
    const r = await app.request('/api/me')
    expect(r.status).toBe(401)
    expect(r.headers.get('www-authenticate')).toBe('Bearer')
    const h = web.withAuth(k, async (_req: Request, auth) => Response.json(auth))
    expect(await (await h(new Request('http://x', { headers: { authorization: `Bearer ${user}` } }))).json()).toEqual({ role: 'user' })
    expect((await h(new Request('http://x', { headers: { authorization: 'Bearer junk' } }))).status).toBe(401)
  })
})
