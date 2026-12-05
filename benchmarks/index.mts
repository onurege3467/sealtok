import { performance } from 'node:perf_hooks'
import { sign, verify, inspect, keys } from '../src/index.js'

const N = Number(process.env.BENCH_N ?? 20_000)
const payload = { userId: 'user-123456', role: 'admin', permissions: ['read', 'write', 'delete'], metadata: { department: 'engineering', level: 5 } }

async function bench(name: string, fn: () => unknown, n = N): Promise<void> {
  for (let i = 0; i < 1000; i++) await fn()
  const t = performance.now()
  for (let i = 0; i < n; i++) await fn()
  const ms = performance.now() - t
  console.log(`${name.padEnd(30)} ${Math.round((n / ms) * 1000).toLocaleString().padStart(9)} ops/s`)
}

const secret = keys.secret()
const ed = await keys.pair()
const local = await sign(payload, secret)
const pub = await sign(payload, ed.privateKey)

await bench('sign   v1.local (AES-GCM)', () => sign(payload, secret))
await bench('verify v1.local (AES-GCM)', () => verify(local, secret))
await bench('sign   v1.public (Ed25519)', () => sign(payload, ed.privateKey))
await bench('verify v1.public (Ed25519)', () => verify(pub, ed.publicKey))
await bench('inspect v1.public', () => inspect(pub))
const proto = await sign(payload, ed.privateKey, { format: 'protobuf' })
await bench('verify v1.public (protobuf)', () => verify(proto, ed.publicKey))

let pq = ''
try {
  const p = await keys.pair('pq')
  pq = await sign(payload, p.privateKey)
  await bench('sign   v3.public (ML-DSA-65)', () => sign(payload, p.privateKey))
  await bench('verify v3.public (ML-DSA-65)', () => verify(pq, p.publicKey))
} catch { console.log('ML-DSA-65 unavailable on this Node') }
console.log(`\ntoken length: v1.local=${local.length}  v1.public=${pub.length}${pq ? `  v3.public=${pq.length}` : ''} chars`)
