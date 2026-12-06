import { describe, it, expect } from 'vitest'
import { sign, verify, keys } from '../src/index.js'
import { authenticate } from '../src/middleware.js'

const oldKey = keys.secret(), newKey = keys.secret(), other = keys.secret()
const ed = await keys.pair('ed25519')
const hdr = (t: string) => (n: string) => (n === 'authorization' ? `Bearer ${t}` : undefined)

describe('key rotation', () => {
  it('accepts tokens from any listed key, in order', async () => {
    const a = await sign({ u: 1 }, oldKey), b = await sign({ u: 2 }, newKey)
    expect(await verify(a, [newKey, oldKey])).toEqual({ u: 1 })
    expect(await verify(b, [newKey, oldKey])).toEqual({ u: 2 })
  })
  it('mixes secret and public keys', async () => {
    const t = await sign({ u: 3 }, ed.privateKey)
    expect(await verify(t, [newKey, ed.publicKey])).toEqual({ u: 3 })
  })
  it('rejects when no key matches', async () => {
    const t = await sign({ u: 1 }, other)
    await expect(verify(t, [newKey, oldKey])).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
  })
  it('stops at a matching key with a final error (expired)', async () => {
    const t = await sign({ u: 1 }, oldKey, { expiresIn: -60 })
    await expect(verify(t, [newKey, oldKey])).rejects.toMatchObject({ code: 'TOKEN_EXPIRED' })
  })
  it('wrong single secret is INVALID_SIGNATURE', async () => {
    await expect(verify(await sign({}, oldKey), newKey)).rejects.toMatchObject({ code: 'INVALID_SIGNATURE' })
  })
  it('rejects empty or bad lists', async () => {
    const t = await sign({}, oldKey)
    await expect(verify(t, [])).rejects.toThrow(TypeError)
    await expect(verify(t, [newKey, ed.privateKey as any])).rejects.toThrow(TypeError)
  })
  it('middleware takes a key list', async () => {
    expect(await authenticate(hdr(await sign({ u: 9 }, oldKey)), [newKey, oldKey])).toEqual({ u: 9 })
    await expect(Promise.resolve().then(() => authenticate(hdr('x'), []))).rejects.toThrow(TypeError)
  })
})
