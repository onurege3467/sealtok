<p align="center">
  <img src="assets/wordmark.svg" width="220" alt="sigil">
</p>

<p align="center">
  <b>Fast, minimal, post-quantum ready tokens for Node.js.</b><br>
  Encrypted or signed. Zero runtime dependencies. A modern JWT alternative.
</p>

---

```bash
npm install sigil
```

```ts
import { sign, verify, keys } from 'sigil'

const key = keys.secret(process.env.SIGIL_SECRET!)   // >= 32 chars

const token = await sign({ userId: 42 }, key, { expiresIn: '15m' })
const { userId } = await verify(token, key)
```

That's the whole API for most apps.

## Why sigil

- **Encrypted by default.** Payloads are sealed with AES-256-GCM, not just base64-encoded. Nobody can read them without the key.
- **No algorithm confusion.** The algorithm is fixed by the key you pass. There's no `alg` field an attacker can swap, and no `none`.
- **Post-quantum when you need it.** One flag switches signing to ML-DSA-65 (NIST FIPS 204, NSA CNSA 2.0).
- **Fast.** Native `node:crypto` and a compact binary format. About 95k verifications/s for encrypted tokens on one core.
- **Small.** No runtime dependencies. Redis and SQLite drivers are optional peers.

## Signed tokens

Use these when other services should verify tokens without being able to create them.

```ts
const { privateKey, publicKey } = await keys.pair()        // Ed25519
const token = await sign({ sub: 'u1' }, privateKey, { issuer: 'auth' })
await verify(token, publicKey, { issuer: 'auth' })
```

### Post-quantum

```ts
const { privateKey, publicKey } = await keys.pair('pq')    // ML-DSA-65, Node >= 24.7
```

|                 | `secret` (AES-256-GCM) | `ed25519`  | `pq` (ML-DSA-65) |
|-----------------|------------------------|------------|------------------|
| Payload hidden  | ✅                     | ❌         | ❌               |
| Quantum-safe    | ✅                     | ❌         | ✅               |
| Token size      | ~0.1 KB                | ~0.15 KB   | ~4.5 KB          |
| Verify ops/s    | ~95k                   | ~27k       | ~13k             |

ML-DSA tokens can exceed the 4 KB cookie limit, so send them in the `Authorization` header.

## Storing keys

```ts
const str = keys.export(privateKey)   // "sgl_ed_sk_…" (keep it in your secret manager)
const key = keys.import(str)
const pub = keys.publicOf(key)
```

## Options

```ts
sign(payload, key, {
  expiresIn: '1h',          // default 1h · '30s' '15m' '7d' or ms
  notBefore: '5m',          // relative to now
  issuer, audience, subject,
  jti: () => crypto.randomUUID(),
  format: 'binary',         // or 'protobuf'
})

verify(token, key, {
  issuer, audience,
  clockTolerance: 5,        // seconds
  maxAge: '1d',
  complete: true,           // return { header, payload } instead of the data
  revocationStore,          // see below
})
```

`inspect(token)` reads a **signed** token's claims without verifying them. It's for debugging only.

## Errors

Every error is a `SigilError` and has a `code`:

| Error | `code` |
|---|---|
| `TokenExpiredError` | `TOKEN_EXPIRED` |
| `TokenNotBeforeError` | `TOKEN_NOT_BEFORE` |
| `InvalidTokenError` | `INVALID_TOKEN` (bad format, wrong key, tampered) |
| `InvalidSignatureError` | `INVALID_SIGNATURE` |
| `AlgorithmMismatchError` | `ALGORITHM_MISMATCH` (wrong key type for this token) |
| `TokenRevokedError` | `TOKEN_REVOKED` |

## Revocation

```ts
import { MemoryStore, RedisStore, SQLiteStore, RevocationManager } from 'sigil'

const store = new MemoryStore()                     // or RedisStore / SQLiteStore
const manager = new RevocationManager({ store })

await manager.revokeToken(await verify(token, key, { complete: true }))
await manager.revokeUser('u1')
await verify(token, key, { revocationStore: store })  // throws TokenRevokedError
```

Identifiers can come from nested paths (`identifierConfig: { userIdPath: 'user.id' }`), composite keys, and fallback chains. See [`examples/revocation.mts`](examples/revocation.mts).

## Security notes

- Keys never travel inside tokens. The token header is authenticated (AAD for encrypted tokens, signed for public ones).
- Tokens without `exp` are rejected, and so are oversized tokens (> 256 KB) before any decoding happens.
- String secrets must be at least 32 characters and are stretched with HKDF-SHA256.
- AES-256-GCM is considered quantum-resistant. Use `keys.pair('pq')` when signatures must be too.

## Requirements

Node.js ≥ 20 (Node ≥ 24.7 for `pq`). ESM and CommonJS.

## License

MIT
