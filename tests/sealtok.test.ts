import { MLDSA65 } from '../src/advanced.js'
import { describe, it, expect } from 'vitest'
import {
  sign, verify, inspect, keys,
  TokenExpiredError, InvalidTokenError, AlgorithmMismatchError, TokenRevokedError, SealtokError,
  MemoryStore, RevocationManager,
} from '../src/index.js'

const PQ = MLDSA65.isSupported()
const PAIRS = (PQ ? ['ed25519', 'pq'] : ['ed25519']) as ('ed25519' | 'pq')[]

describe('sealtok public API', () => {
  it('secret: sign → verify returns the payload', async () => {
    const key = keys.secret()
    const token = await sign({ userId: 1, role: 'admin' }, key)
    expect(await verify(token, key)).toEqual({ userId: 1, role: 'admin' })
  })

  it('secret from env string is deterministic; short strings rejected', async () => {
    const env = 'a-very-long-environment-secret-value-123'
    const token = await sign({ a: 1 }, keys.secret(env))
    expect(await verify(token, keys.secret(env))).toEqual({ a: 1 })
    expect(() => keys.secret('short')).toThrow(TypeError)
  })

  it.each(PAIRS)('%s: sign with private, verify with public', async (kind) => {
    const { privateKey, publicKey } = await keys.pair(kind)
    const token = await sign({ id: 'x' }, privateKey, { issuer: 'sealtok', audience: 'api' })
    expect(await verify(token, publicKey, { issuer: 'sealtok', audience: 'api' })).toEqual({ id: 'x' })
    expect(inspect(token).payload.iss).toBe('sealtok')
    expect(keys.publicOf(privateKey).bytes).toEqual(publicKey.bytes)
  })

  it('complete: true returns header and claims', async () => {
    const key = keys.secret()
    const token = await sign({ a: 1 }, key, { subject: 'u1', jti: 'j1' })
    const d = await verify(token, key, { complete: true })
    expect(d.payload.sub).toBe('u1')
    expect(d.payload.jti).toBe('j1')
    expect(d.payload.exp! - d.payload.iat!).toBe(3600)
  })

  it.skipIf(!PQ)('algorithm is bound to the key type (no downgrade)', async () => {
    const ed = await keys.pair('ed25519')
    const pq = await keys.pair('pq')
    const edToken = await sign({ a: 1 }, ed.privateKey)
    await expect(verify(edToken, pq.publicKey)).rejects.toThrow(AlgorithmMismatchError)
    await expect(verify(edToken, keys.secret())).rejects.toThrow(AlgorithmMismatchError)
  })

  it('rejects wrong keys and wrong key roles', async () => {
    const token = await sign({ a: 1 }, keys.secret())
    await expect(verify(token, keys.secret())).rejects.toMatchObject({ code: "INVALID_SIGNATURE" })
    const { privateKey } = await keys.pair()
    // @ts-expect-error private key is not a verifying key
    await expect(verify(token, privateKey)).rejects.toThrow(TypeError)
  })

  it('expired tokens throw TokenExpiredError (a SealtokError)', async () => {
    const key = keys.secret()
    const token = await sign({ a: 1 }, key, { expiresIn: -10_000 })
    const err = await verify(token, key).catch((e) => e)
    expect(err).toBeInstanceOf(TokenExpiredError)
    expect(err).toBeInstanceOf(SealtokError)
  })

  it.skipIf(!PQ)('keys export/import round-trip', async () => {
    const s = keys.secret()
    const { privateKey, publicKey } = await keys.pair('pq')
    for (const k of [s, privateKey, publicKey]) {
      const str = keys.export(k)
      expect(str.startsWith('stk_')).toBe(true)
      expect(keys.import(str)).toEqual(k)
    }
    expect(() => keys.import('nope')).toThrow(TypeError)
    expect(Object.isFrozen(s)).toBe(true)
  })

  it('revocation works through verify options', async () => {
    const key = keys.secret()
    const store = new MemoryStore()
    const token = await sign({ userId: 'u' }, key, { jti: 'rev-1' })
    const decoded = await verify(token, key, { complete: true })
    await new RevocationManager({ store }).revokeToken(decoded)
    await expect(verify(token, key, { revocationStore: store })).rejects.toThrow(TokenRevokedError)
  })

  it('user revocation honours the store identifierConfig (nested path)', async () => {
    const key = keys.secret()
    const cfg = { userIdPath: 'user.id' }
    const store = new MemoryStore({ identifierConfig: cfg })
    const token = await sign({ user: { id: 'u9' } }, key)
    await verify(token, key, { revocationStore: store })
    await new RevocationManager({ store, identifierConfig: cfg }).revokeUser('u9')
    await expect(verify(token, key, { revocationStore: store })).rejects.toThrow(TokenRevokedError)
  })
})
