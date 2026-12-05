import { randomBytes } from 'node:crypto'
import { performance } from 'node:perf_hooks'
import { createToken, verifyToken, Ed25519 } from '../src/index.js'

const SECRET = randomBytes(32)
const KEYS = await Ed25519.generateKeyPair()
const N = Number(process.env.BENCH_N ?? 20_000)
const payload = { userId: 'user-123456', role: 'admin', permissions: ['read', 'write', 'delete'], metadata: { department: 'engineering', level: 5 } }

async function bench(name: string, fn: () => Promise<unknown>): Promise<void> {
  for (let i = 0; i < 1000; i++) await fn()
  const t = performance.now()
  for (let i = 0; i < N; i++) await fn()
  const ms = performance.now() - t
  console.log(`${name.padEnd(28)} ${Math.round((N / ms) * 1000).toLocaleString()} ops/s`)
}

const local = (await createToken({ format: 'binary', algorithm: 'v1.local', secret: SECRET, payload, expiresIn: '1h' })).token
const pub = (await createToken({ format: 'binary', algorithm: 'v1.public', privateKey: KEYS.privateKey, payload, expiresIn: '1h' })).token

await bench('create v1.local (binary)', () => createToken({ format: 'binary', algorithm: 'v1.local', secret: SECRET, payload, expiresIn: '1h' }))
await bench('verify v1.local (binary)', () => verifyToken(local, { secret: SECRET }))
await bench('create v1.public (binary)', () => createToken({ format: 'binary', algorithm: 'v1.public', privateKey: KEYS.privateKey, payload, expiresIn: '1h' }))
await bench('verify v1.public (binary)', () => verifyToken(pub, { publicKey: KEYS.publicKey }))

const { MLDSA65 } = await import('../src/index.js')
const PQ = await MLDSA65.generateKeyPair()
const pq = (await createToken({ format: 'binary', algorithm: 'v3.public', privateKey: PQ.privateKey, payload, expiresIn: '1h' })).token
await bench('create v3.public (ML-DSA-65)', () => createToken({ format: 'binary', algorithm: 'v3.public', privateKey: PQ.privateKey, payload, expiresIn: '1h' }))
await bench('verify v3.public (ML-DSA-65)', () => verifyToken(pq, { publicKey: PQ.publicKey }))
console.log(`\ntoken length: v1.public=${pub.length}  v3.public=${pq.length} chars`)
