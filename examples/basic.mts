// npx tsx examples/basic.mts
import { sign, verify, inspect, keys, TokenExpiredError } from '../src/index.js'

// 1. Encrypted token (payload hidden)
const secret = keys.secret(process.env.SEALTOK_SECRET ?? 'dev-only-secret-change-me-0123456789')
const token = await sign({ userId: 42, role: 'admin' }, secret, { expiresIn: '15m' })
console.log('encrypted:', token.length, 'chars ->', await verify(token, secret))

// 2. Signed token (anyone with the public key can verify)
const ed = await keys.pair()
const signed = await sign({ sub: 'u1' }, ed.privateKey, { issuer: 'auth' })
console.log('ed25519:  ', signed.length, 'chars ->', await verify(signed, ed.publicKey, { issuer: 'auth' }))
console.log('inspect:  ', inspect(signed).payload.iss)

// 3. Post-quantum signed token
const pq = await keys.pair('pq')
const pqToken = await sign({ sub: 'u1' }, pq.privateKey)
console.log('ml-dsa-65:', pqToken.length, 'chars ->', await verify(pqToken, pq.publicKey))

// 4. Persist keys
console.log('export:   ', keys.export(ed.publicKey).slice(0, 24) + '…')

// 5. Errors
const old = await sign({ a: 1 }, secret, { expiresIn: -1000 })
await verify(old, secret).catch((e) => console.log('expired:  ', e instanceof TokenExpiredError, e.code))
