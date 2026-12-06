import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import type { AddressInfo } from 'node:net'
import express from 'express'
import Fastify from 'fastify'
import { Hono } from 'hono'
import { sign, keys, MemoryStore, RevocationManager, verify } from '../src/index.js'
import { expressAuth, fastifyAuth, koaAuth, honoAuth, withAuth, tokenFrom, authenticate, AuthError } from '../src/middleware.js'

const key = keys.secret()
const store = new MemoryStore({ autoCleanupInterval: 0 })
// Tokens are made at load time: the test cases below are built while the file is collected
const good = await sign({ userId: 'u1' }, key, { audience: 'api' })
const expired = await sign({ userId: 'u1' }, key, { expiresIn: -60 }) // expired a minute ago
const other = await sign({ userId: 'u1' }, keys.secret())
const revoked = await sign({ userId: 'u2' }, key, { jti: 'r1' })
await new RevocationManager({ store }).revokeToken(await verify(revoked, key, { complete: true }))
afterAll(() => store.disconnect())

// Every adapter must give the same answers for the same request
type Case = { name: string; headers: Record<string, string>; status: number; error?: string; auth?: unknown }
const cases = (): Case[] => [
  { name: 'valid bearer token', headers: { authorization: `Bearer ${good}` }, status: 200, auth: { userId: 'u1' } },
  { name: 'lowercase scheme and extra spaces', headers: { authorization: `bearer   ${good}` }, status: 200, auth: { userId: 'u1' } },
  { name: 'missing token', headers: {}, status: 401, error: 'unauthorized' },
  { name: 'wrong scheme', headers: { authorization: `Basic ${good}` }, status: 401, error: 'unauthorized' },
  { name: 'garbage token', headers: { authorization: 'Bearer abc.def' }, status: 401, error: 'invalid_token' },
  { name: 'expired token', headers: { authorization: `Bearer ${expired}` }, status: 401, error: 'invalid_token' },
  { name: 'token from another key', headers: { authorization: `Bearer ${other}` }, status: 401, error: 'invalid_token' },
  { name: 'revoked token', headers: { authorization: `Bearer ${revoked}` }, status: 401, error: 'invalid_token' },
  { name: 'token in cookie', headers: { cookie: `a=1; session=${encodeURIComponent(good)}; b=2` }, status: 200, auth: { userId: 'u1' } },
  { name: 'cookie with a different name', headers: { cookie: `other=${good}` }, status: 401, error: 'unauthorized' },
  { name: 'header wins over cookie', headers: { authorization: `Bearer ${other}`, cookie: `session=${good}` }, status: 401, error: 'invalid_token' },
]
const opts = { cookie: 'session', revocationStore: store }

async function check(res: { status: number; headers: Headers | Record<string, any>; json: () => Promise<any> }, c: Case) {
  const body = await res.json()
  expect(res.status, body.message).toBe(c.status)
  if (c.status === 200) expect(body).toEqual({ auth: c.auth })
  else {
    expect(body.error).toBe(c.error)
    const www = res.headers instanceof Headers ? res.headers.get('www-authenticate') : res.headers['www-authenticate']
    expect(www).toMatch(c.error === 'invalid_token' ? /^Bearer error="invalid_token"/ : /^Bearer$/)
  }
}

describe('express', () => {
  let url: string, server: any
  beforeAll(async () => {
    const app = express()
    app.get('/me', expressAuth(key, opts), (req: any, res) => res.json({ auth: req.auth }))
    app.get('/opt', expressAuth(key, { optional: true }), (req: any, res) => res.json({ auth: req.auth ?? null }))
    app.get('/aud', expressAuth(key, { audience: 'other' }), (req: any, res) => res.json({ auth: req.auth }))
    server = app.listen(0); await new Promise((r) => server.once('listening', r))
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  afterAll(() => new Promise((r) => server.close(r)))
  for (const c of cases()) it(c.name, async () => check(await fetch(url + '/me', { headers: c.headers }), c))
  it('optional: no token passes with auth undefined', async () => {
    expect(await (await fetch(url + '/opt')).json()).toEqual({ auth: null })
  })
  it('optional: a bad token still fails', async () => {
    expect((await fetch(url + '/opt', { headers: { authorization: 'Bearer x.y' } })).status).toBe(401)
  })
  it('verify options pass through (audience)', async () => {
    expect((await fetch(url + '/aud', { headers: { authorization: `Bearer ${good}` } })).status).toBe(401)
  })
})

describe('fastify', () => {
  const app = Fastify()
  beforeAll(async () => {
    app.get('/me', { preHandler: fastifyAuth(key, opts) }, async (req: any) => ({ auth: req.auth }))
    app.get('/opt', { preHandler: fastifyAuth(key, { optional: true, property: 'user' }) }, async (req: any) => ({ auth: req.user ?? null }))
    await app.ready()
  })
  afterAll(() => app.close())
  const inject = async (path: string, headers: Record<string, string>) => {
    const r = await app.inject({ method: 'GET', url: path, headers })
    return { status: r.statusCode, headers: r.headers, json: async () => r.json() }
  }
  for (const c of cases()) it(c.name, async () => check(await inject('/me', c.headers), c))
  it('optional with a custom property', async () => {
    expect(await (await inject('/opt', {})).json()).toEqual({ auth: null })
    expect(await (await inject('/opt', { authorization: `Bearer ${good}` })).json()).toEqual({ auth: { userId: 'u1' } })
  })
})

describe('hono', () => {
  const app = new Hono<{ Variables: { auth: unknown } }>()
  app.use('/me', honoAuth(key, opts) as any)
  app.get('/me', (c) => c.json({ auth: c.get('auth') }))
  for (const c of cases()) it(c.name, async () => check(await app.request('/me', { headers: c.headers }), c))
})

describe('withAuth (Fetch API / Next.js route handler)', () => {
  const GET = withAuth(key, async (_req: Request, auth) => Response.json({ auth }), opts)
  for (const c of cases()) it(c.name, async () => check(await GET(new Request('http://x/me', { headers: c.headers })), c))
  it('passes extra handler arguments through (Next.js context)', async () => {
    const h = withAuth(key, async (_r: Request, auth, ctx: { params: { id: string } }) => Response.json({ auth, id: ctx.params.id }))
    const r = await h(new Request('http://x', { headers: { authorization: `Bearer ${good}` } }), { params: { id: '7' } })
    expect(await r.json()).toEqual({ auth: { userId: 'u1' }, id: '7' })
  })
})

describe('core helpers', () => {
  const h = (m: Record<string, string>) => (n: string) => m[n]
  it('tokenFrom: getToken replaces the default lookup', () => {
    expect(tokenFrom(h({ 'x-token': 't' }), { getToken: (g) => g('x-token') })).toBe('t')
    expect(tokenFrom(h({ authorization: 'Bearer z' }), { getToken: () => undefined })).toBeUndefined()
  })
  it('tokenFrom: malformed cookie encoding is kept as is', () => {
    expect(tokenFrom(h({ cookie: 's=%E0%A4%A' }), { cookie: 's' })).toBe('%E0%A4%A')
  })
  it('tokenFrom: Bearer with no token is ignored', () => {
    expect(tokenFrom(h({ authorization: 'Bearer ' }))).toBeUndefined()
  })
  it('authenticate rethrows configuration errors instead of answering 401', async () => {
    await expect(authenticate(h({ authorization: `Bearer ${good}` }), {} as any)).rejects.toThrow(TypeError)
  })
  it('AuthError challenge keeps only RFC 6750 characters (header stays valid)', () => {
    expect(new AuthError('a "b"\\c\nd 必須', 'invalid_token').challenge).toBe(`Bearer error="invalid_token", error_description="a bcd "`)
    expect(new AuthError('x 必須', 'invalid_token').body.message).toBe('x 必須') // full text stays in the body
  })
})

describe('koa', () => {
  let url: string, server: any
  beforeAll(async () => {
    const Koa = (await import('koa')).default
    const app = new Koa()
    app.use(koaAuth(key, opts) as any)
    app.use((ctx) => { ctx.body = { auth: ctx.state.auth } })
    server = app.listen(0); await new Promise((r) => server.once('listening', r))
    url = `http://127.0.0.1:${(server.address() as AddressInfo).port}`
  })
  afterAll(() => new Promise((r) => server.close(r)))
  for (const c of cases()) it(c.name, async () => check(await fetch(url, { headers: c.headers }), c))
})

describe('authorize and complete, on every adapter', () => {
  const admin = sign({ userId: 'a', role: 'admin' }, key, { subject: 'a', jti: 'j-a' })
  const user = sign({ userId: 'u', role: 'user' }, key)
  const isAdmin = (a: { role?: string }) => a.role === 'admin'
  const isAdminAsync = async (a: { role?: string }) => { await new Promise((r) => setTimeout(r, 1)); return a.role === 'admin' }

  // Each adapter as a function: (options, headers) -> { status, body, www }
  type Run = (o: any, h: Record<string, string>) => Promise<{ status: number; body: any; www: string | null }>
  const fromFetch = async (r: Response) => ({ status: r.status, body: await r.json(), www: r.headers.get('www-authenticate') })
  const adapters: Record<string, Run> = {
    express: async (o, h) => {
      const app = express(); app.get('/', expressAuth(key, o), (req: any, res) => res.json({ auth: req.auth }))
      const s = app.listen(0); await new Promise((r) => s.once('listening', r))
      try { return await fromFetch(await fetch(`http://127.0.0.1:${(s.address() as AddressInfo).port}/`, { headers: h })) } finally { s.close() }
    },
    fastify: async (o, h) => {
      const app = Fastify(); app.get('/', { preHandler: fastifyAuth(key, o) }, async (req: any) => ({ auth: req.auth }))
      const r = await app.inject({ url: '/', headers: h }); await app.close()
      return { status: r.statusCode, body: r.json(), www: (r.headers['www-authenticate'] as string) ?? null }
    },
    koa: async (o, h) => {
      const Koa = (await import('koa')).default; const app = new Koa()
      app.use(koaAuth(key, o) as any); app.use((ctx) => { ctx.body = { auth: ctx.state.auth } })
      const s = app.listen(0); await new Promise((r) => s.once('listening', r))
      try { return await fromFetch(await fetch(`http://127.0.0.1:${(s.address() as AddressInfo).port}/`, { headers: h })) } finally { s.close() }
    },
    hono: async (o, h) => {
      const app = new Hono(); app.use('/', honoAuth(key, o) as any); app.get('/', (c: any) => c.json({ auth: c.get('auth') }))
      return fromFetch(await app.request('/', { headers: h }))
    },
    withAuth: async (o, h) => fromFetch(await withAuth(key, async (_r: Request, auth) => Response.json({ auth }), o)(new Request('http://x/', { headers: h }))),
  }

  for (const [name, run] of Object.entries(adapters)) {
    it(`${name}: authorize lets an admin through`, async () => {
      const r = await run({ authorize: isAdmin }, { authorization: `Bearer ${await admin}` })
      expect(r.status).toBe(200); expect(r.body.auth.role).toBe('admin')
    })
    it(`${name}: authorize refuses with 403 insufficient_scope`, async () => {
      const r = await run({ authorize: isAdmin }, { authorization: `Bearer ${await user}` })
      expect(r.status).toBe(403); expect(r.body.error).toBe('insufficient_scope')
      expect(r.www).toMatch(/^Bearer error="insufficient_scope"/)
    })
    it(`${name}: async authorize`, async () => {
      expect((await run({ authorize: isAdminAsync }, { authorization: `Bearer ${await user}` })).status).toBe(403)
      expect((await run({ authorize: isAdminAsync }, { authorization: `Bearer ${await admin}` })).status).toBe(200)
    })
    it(`${name}: a bad token is 401 before authorize runs`, async () => {
      let called = false
      const r = await run({ authorize: () => (called = true) }, { authorization: 'Bearer x.y' })
      expect(r.status).toBe(401); expect(called).toBe(false)
    })
    it(`${name}: complete stores registered claims`, async () => {
      const r = await run({ complete: true }, { authorization: `Bearer ${await admin}` })
      expect(r.status).toBe(200)
      expect(r.body.auth.payload).toMatchObject({ sub: 'a', jti: 'j-a', data: { role: 'admin' } })
      expect(typeof r.body.auth.payload.exp).toBe('number')
    })
    it(`${name}: authorize sees the decoded token with complete`, async () => {
      const r = await run({ complete: true, authorize: (d: any) => d.payload.sub === 'a' }, { authorization: `Bearer ${await admin}` })
      expect(r.status).toBe(200)
    })
  }

  it('a wrong key fails when the middleware is created, not per request', () => {
    for (const f of [expressAuth, fastifyAuth, koaAuth, honoAuth]) expect(() => f({} as any)).toThrow(TypeError)
    expect(() => withAuth({} as any, async () => new Response())).toThrow(TypeError)
  })
  it('an exception inside authorize is not turned into 401/403', async () => {
    const h = withAuth(key, async () => new Response('ok'), { authorize: () => { throw new Error('db down') } })
    await expect(h(new Request('http://x', { headers: { authorization: `Bearer ${good}` } }))).rejects.toThrow('db down')
  })
})
