import { describe, it, expect, beforeAll, afterAll } from 'vitest'
import type { AddressInfo } from 'node:net'
import express from 'express'
import Fastify from 'fastify'
import { Hono } from 'hono'
import { sign, keys, MemoryStore, RevocationManager, verify } from '../src/index.js'
import { expressAuth, fastifyAuth, honoAuth, withAuth, tokenFrom, authenticate, AuthError } from '../src/middleware.js'

const key = keys.secret()
const store = new MemoryStore({ autoCleanupInterval: 0 })
// Tokens are made at load time: the test cases below are built while the file is collected
const good = await sign({ userId: 'u1' }, key, { audience: 'api' })
const expired = await sign({ userId: 'u1' }, key, { expiresIn: 1 }) // 1 ms
const other = await sign({ userId: 'u1' }, keys.secret())
const revoked = await sign({ userId: 'u2' }, key, { jti: 'r1' })
await new RevocationManager({ store }).revokeToken(await verify(revoked, key, { complete: true }))
await new Promise((r) => setTimeout(r, 1100)) // let `expired` pass its exp (second resolution)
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
  it('AuthError challenge escapes quotes', () => {
    expect(new AuthError('a "b"', 'invalid_token').challenge).toBe(`Bearer error="invalid_token", error_description="a 'b'"`)
  })
})
