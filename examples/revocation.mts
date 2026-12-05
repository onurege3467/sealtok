// npx tsx examples/revocation.mts
import { sign, verify, keys, MemoryStore, RevocationManager, TokenRevokedError } from '../src/index.js'

const key = keys.secret()
// Identifiers can be read from nested paths in the payload
const store = new MemoryStore({ identifierConfig: { userIdPath: 'user.id' } })
const manager = new RevocationManager({ store, identifierConfig: { userIdPath: 'user.id' } })

const a = await sign({ user: { id: 'u1' } }, key, { jti: 'session-a' })
const b = await sign({ user: { id: 'u1' } }, key, { jti: 'session-b' })

// Revoke one token
await manager.revokeToken(await verify(a, key, { complete: true }))
await verify(a, key, { revocationStore: store }).catch((e) => console.log('a revoked:', e instanceof TokenRevokedError))
console.log('b still ok:', await verify(b, key, { revocationStore: store }))

// Revoke every token of a user
await manager.revokeUser('u1')
await verify(b, key, { revocationStore: store }).catch((e) => console.log('b revoked:', e instanceof TokenRevokedError))
