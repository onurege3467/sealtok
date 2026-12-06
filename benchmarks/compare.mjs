// Compare with JWT libraries. Run in a folder with: npm i sealtok jose jsonwebtoken && node compare.mjs
import { randomBytes, createSecretKey, generateKeyPairSync } from 'node:crypto'
import jwt from 'jsonwebtoken'
import * as jose from 'jose'
import { sign, verify, keys, configure } from 'sealtok'
configure({ threads: false }) // one call at a time: compare per-call cost
const N = Number(process.env.N ?? 30000)
const payload = { userId: 'user-123456', role: 'admin', permissions: ['read', 'write', 'delete'], metadata: { department: 'engineering', level: 5 } }
const res = []
async function b(group, name, fn) {
  for (let i = 0; i < 1000; i++) await fn()
  const t = performance.now(); for (let i = 0; i < N; i++) await fn()
  const ops = Math.round(N / (performance.now() - t) * 1000)
  res.push([group, name, ops]); console.log(group.padEnd(22), name.padEnd(34), ops.toLocaleString().padStart(9))
}
// --- shared secret, encrypted (payload hidden)
const sk = keys.secret(); const raw = randomBytes(32); const jk = createSecretKey(raw)
const st = await sign(payload, sk, { expiresIn: '1h' })
const jwe = await new jose.EncryptJWT(payload).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' }).setIssuedAt().setExpirationTime('1h').encrypt(raw)
await b('encrypted, secret', 'sealtok sign', () => sign(payload, sk, { expiresIn: '1h' }))
await b('encrypted, secret', 'jose EncryptJWT (dir+A256GCM)', () => new jose.EncryptJWT(payload).setProtectedHeader({ alg: 'dir', enc: 'A256GCM' }).setIssuedAt().setExpirationTime('1h').encrypt(raw))
await b('encrypted, secret', 'sealtok verify', () => verify(st, sk))
await b('encrypted, secret', 'jose jwtDecrypt', () => jose.jwtDecrypt(jwe, raw))
// --- shared secret, signed only (payload readable)
const hs = jwt.sign(payload, raw, { algorithm: 'HS256', expiresIn: '1h' })
const jhs = await new jose.SignJWT(payload).setProtectedHeader({ alg: 'HS256' }).setIssuedAt().setExpirationTime('1h').sign(jk)
await b('signed, secret (HS256)', 'jsonwebtoken sign', () => jwt.sign(payload, raw, { algorithm: 'HS256', expiresIn: '1h' }))
await b('signed, secret (HS256)', 'jose SignJWT', () => new jose.SignJWT(payload).setProtectedHeader({ alg: 'HS256' }).setIssuedAt().setExpirationTime('1h').sign(jk))
await b('signed, secret (HS256)', 'jsonwebtoken verify', () => jwt.verify(hs, raw, { algorithms: ['HS256'] }))
await b('signed, secret (HS256)', 'jose jwtVerify', () => jose.jwtVerify(jhs, jk))
// --- Ed25519 public key
const ed = await keys.pair(); const st2 = await sign(payload, ed.privateKey)
const { privateKey, publicKey } = generateKeyPairSync('ed25519')
const jed = await new jose.SignJWT(payload).setProtectedHeader({ alg: 'EdDSA' }).setIssuedAt().setExpirationTime('1h').sign(privateKey)
await b('signed, Ed25519', 'sealtok sign', () => sign(payload, ed.privateKey))
await b('signed, Ed25519', 'jose SignJWT (EdDSA)', () => new jose.SignJWT(payload).setProtectedHeader({ alg: 'EdDSA' }).setIssuedAt().setExpirationTime('1h').sign(privateKey))
await b('signed, Ed25519', 'sealtok verify', () => verify(st2, ed.publicKey))
await b('signed, Ed25519', 'jose jwtVerify (EdDSA)', () => jose.jwtVerify(jed, publicKey))
console.log(`\nsizes: sealtok secret=${st.length} jose JWE=${jwe.length} | HS256 jwt=${hs.length} | sealtok ed25519=${st2.length} jose EdDSA=${jed.length}`)
console.log(`node ${process.version}, jose ${(await import('jose/package.json', { with: { type: 'json' } }).catch(() => ({ default: {} }))).default.version ?? ''}`)
