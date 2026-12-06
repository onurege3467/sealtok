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
