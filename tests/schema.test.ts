import { describe, it, expect, expectTypeOf } from 'vitest'
import { z } from 'zod'
import { sign, verify, keys, SchemaError, type StandardSchemaV1 } from '../src/index.js'
import * as web from '../src/web.js'
import { authenticate } from '../src/middleware.js'

const User = z.object({ id: z.number(), role: z.enum(['admin', 'user']), plan: z.string().default('free') })
const k = keys.secret()

describe('Standard Schema', () => {
  it('validates, types and transforms the payload (Zod)', async () => {
    const u = await verify(await sign({ id: 1, role: 'admin' }, k), k, { schema: User })
    expectTypeOf(u).toEqualTypeOf<{ id: number; role: 'admin' | 'user'; plan: string }>()
    expect(u).toEqual({ id: 1, role: 'admin', plan: 'free' })
    const full = await verify(await sign({ id: 2, role: 'user' }, k), k, { schema: User, complete: true })
    expect(full.payload.data).toEqual({ id: 2, role: 'user', plan: 'free' })
  })

  it('rejects a genuine token with the wrong shape', async () => {
    const e = await verify(await sign({ id: 'x', role: 'root' }, k), k, { schema: User }).catch(x => x)
    expect(e).toBeInstanceOf(SchemaError)
    expect(e.code).toBe('INVALID_PAYLOAD')
    expect(e.issues.map((i: any) => i.path)).toEqual(['id', 'role'])
  })

  it('checks the signature before the schema', async () => {
    await expect(verify(await sign({ id: 'x' }, keys.secret()), k, { schema: User })).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
  })

  it('works with a hand-written async schema and on the web entry', async () => {
    const even: StandardSchemaV1<unknown, { n: number }> = { '~standard': { version: 1, vendor: 'x', validate: async (v: any) => (v.n % 2 ? { issues: [{ message: 'odd', path: [{ key: 'n' }] }] } : { value: v }) } }
    const wk = await web.keys.secret()
    expect(await web.verify(await web.sign({ n: 2 }, wk), wk, { schema: even })).toEqual({ n: 2 })
    await expect(web.verify(await web.sign({ n: 3 }, wk), wk, { schema: even })).rejects.toMatchObject({ code: 'INVALID_PAYLOAD', issues: [{ message: 'odd', path: 'n' }] })
    await expect(verify(await sign({}, k), k, { schema: {} as any })).rejects.toThrow(TypeError)
  })

  it('middleware answers 401 for a bad payload', async () => {
    const t = await sign({ id: 'x' }, k)
    await expect(authenticate(n => (n === 'authorization' ? `Bearer ${t}` : undefined), k, { schema: User })).rejects.toMatchObject({ status: 401 })
  })
})
