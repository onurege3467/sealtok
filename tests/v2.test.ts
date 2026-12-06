import { describe, it, expect } from 'vitest'
import { sign, keys, inspect, verify } from '../src/index.js'
import * as web from '../src/web.js'

describe('default jti', () => {
  it('node: random per token, false omits, explicit kept', async () => {
    const { privateKey } = await keys.pair()
    const a = inspect(await sign({}, privateKey)).payload.jti, b = inspect(await sign({}, privateKey)).payload.jti
    expect(a).toMatch(/^[0-9a-f-]{36}$/)
    expect(a).not.toBe(b)
    expect(inspect(await sign({}, privateKey, { jti: false })).payload.jti).toBeUndefined()
    expect(inspect(await sign({}, privateKey, { jti: 'x' })).payload.jti).toBe('x')
  })
  it('web: same rules', async () => {
    const k = await web.keys.secret()
    const n = keys.import(web.keys.export(k)) as any
    expect((await verify(await web.sign({}, k), n, { complete: true })).payload.jti).toMatch(/^[0-9a-f-]{36}$/)
    expect((await verify(await web.sign({}, k, { jti: false }), n, { complete: true })).payload.jti).toBeUndefined()
  })
})

describe('error classes', async () => {
  const { MalformedTokenError, ClaimError, InvalidTokenError } = await import('../src/index.js')
  const k = keys.secret()
  it('malformed vs claim, both still InvalidTokenError', async () => {
    const m = await verify('garbage', k).catch(e => e)
    expect(m).toBeInstanceOf(MalformedTokenError); expect(m).toBeInstanceOf(InvalidTokenError); expect(m.code).toBe('MALFORMED_TOKEN')
    const c = await verify(await sign({}, k, { audience: 'a' }), k, { audience: 'b' }).catch(e => e)
    expect(c).toBeInstanceOf(ClaimError); expect(c.claim).toBe('aud'); expect(c.code).toBe('INVALID_CLAIM')
    const i = await verify(await sign({}, k, { issuer: 'a' }), k, { issuer: 'b' }).catch(e => e)
    expect(i.claim).toBe('iss')
  })
})
