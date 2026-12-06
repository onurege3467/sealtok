<p align="center">
  <img src="assets/wordmark.svg" width="260" alt="sealtok">
</p>

<p align="center">
  <b>Fast, minimal, post-quantum ready tokens for Node.js.</b><br>
  Encrypted or signed. Zero runtime dependencies. A modern JWT alternative.
</p>

<p align="center">
  <a href="https://www.npmjs.com/package/sealtok"><img src="https://img.shields.io/npm/v/sealtok?color=2b6cb0" alt="npm version"></a>
  <a href="https://github.com/onurege3467/sealtok/actions/workflows/ci.yml"><img src="https://github.com/onurege3467/sealtok/actions/workflows/ci.yml/badge.svg" alt="CI"></a>
  <a href="https://www.npmjs.com/package/sealtok#provenance"><img src="https://img.shields.io/badge/npm-provenance-2b6cb0" alt="npm provenance"></a>
  <img src="https://img.shields.io/badge/dependencies-0-2b6cb0" alt="zero dependencies">
  <a href="https://bundlephobia.com/package/sealtok"><img src="https://img.shields.io/bundlephobia/minzip/sealtok?color=2b6cb0" alt="bundle size"></a>
  <img src="https://img.shields.io/badge/types-included-2b6cb0" alt="TypeScript types included">
  <a href="LICENSE"><img src="https://img.shields.io/npm/l/sealtok?color=2b6cb0" alt="MIT license"></a>
</p>

<p align="center">
  <a href="https://onurege3467.github.io/sealtok/">Website & live demo</a> ·
  <a href="https://github.com/onurege3467/sealtok/wiki">Wiki</a> ·
  <a href="#api-reference">API reference</a>
</p>

---

```bash
npm install sealtok
```

```ts
import { sign, verify, keys } from 'sealtok'

const key = keys.secret(process.env.SEALTOK_SECRET!)   // a string of at least 32 characters

const token = await sign({ userId: 42 }, key, { expiresIn: '15m' })
const { userId } = await verify(token, key)
```

For most apps, that is all you need.

## Contents

- [Why sealtok](#why-sealtok)
- [Why not JWT?](#why-not-jwt)
- [Choosing a key type](#choosing-a-key-type)
- [Keys](#keys)
- [Signing](#signing)
- [Verifying](#verifying)
- [Inspecting](#inspecting)
- [Errors](#errors)
- [Frameworks](#frameworks)
- [Sharing public keys](#sharing-public-keys-between-services)
- [Edge and browsers](#edge-and-browsers)
- [Revocation](#revocation)
- [Sessions and refresh tokens](#sessions-and-refresh-tokens)
- [Token format](#token-format)
- [Security model](#security-model)
- [Performance](#performance)
- [Recipes](#recipes)
- [API reference](#api-reference)
- [Migrating](#migrating)
- [History](#history)
- [FAQ](#faq)
- [Development](#development)

## Why sealtok

- **Encrypted by default.** Payloads are sealed with AES-256-GCM, not just base64-encoded. Without the key, nobody can read them.
- **No algorithm confusion.** The key you pass decides the algorithm. There is no `alg` field for an attacker to swap, and no `none`.
- **Post-quantum when you need it.** One argument switches signing to ML-DSA-65 (NIST FIPS 204, listed in NSA CNSA 2.0). Few token libraries for Node.js offer post-quantum signatures at all.
- **Fast.** About 5–7× faster than `jsonwebtoken` and `jose` for secret-key tokens on one core, while also encrypting the payload ([comparison](#compared-with-jwt-libraries)). Signatures can use every core.
- **Small.** No runtime dependencies. The Redis and SQLite drivers are optional peer dependencies, needed only if you use those stores.
- **Revocation built in.** Memory, Redis and SQLite stores can revoke by token, user, session or a composite key.

## Why not JWT?

JWT works, but its design leaves several well-known traps to every application. sealtok closes them by design rather than by configuration:

| JWT | sealtok |
|---|---|
| The token says which algorithm verifies it (`alg`). Forgetting `algorithms: [...]` has led to `alg: none` and RS256/HS256 confusion attacks. | There is no algorithm field to trust. The key type decides the algorithm, and a mismatched key is refused. |
| Payloads are only base64-encoded. Anyone holding the token can read the claims. Encryption (JWE) is a separate, rarely used and much slower spec. | Secret-key tokens are encrypted with AES-256-GCM by default, and they are faster than signed-only JWTs. |
| JSON header and claims, base64-encoded twice: tokens are larger. | Compact binary format: 245 characters where an equivalent HS256 JWT has 299. |
| No standard post-quantum algorithm yet. | ML-DSA-65 (NIST FIPS 204) with `keys.pair('pq')`. |
| Revocation is left to you. | Revocation by token, user, session or composite key, with memory, Redis and SQLite stores. |

If you must interoperate with other systems that only accept JWT, keep using JWT. If you control both ends, sealtok is simpler to use safely. [Migrating from JWT](#from-jwt-jsonwebtoken-jose) shows the mapping.

## Choosing a key type

|                     | `keys.secret()` | `keys.pair()` | `keys.pair('pq')` |
|---------------------|-----------------|---------------|-------------------|
| Algorithm           | AES-256-GCM (`v2.local`) | Ed25519 (`v1.public`) | ML-DSA-65 (`v3.public`) |
| Who can create tokens | anyone with the key | private-key holder | private-key holder |
| Who can verify      | anyone with the key | anyone with the public key | anyone with the public key |
| Payload hidden      | ✅ encrypted | ❌ readable by anyone | ❌ readable by anyone |
| Quantum-safe        | ✅ | ❌ | ✅ |
| Token size (sample payload) | ~245 chars | ~295 chars | ~4.6 KB |
| Verify ops/s (Node 26; one core → 64 in flight) | ~360k | ~28k → ~90k | ~14k → ~45k |
| Node.js             | ≥ 20 | ≥ 20 | ≥ 24.7 |

How to pick:

- **One service issues and checks its own tokens** (sessions, API keys, password-reset links): use `secret`.
- **Other services must verify tokens but must not be able to create them** (microservices, a public API gateway): use `pair()`.
- **Signatures must stay unforgeable against future quantum computers** (long-lived tokens, regulated environments): use `pair('pq')`.

## Keys

Keys are frozen objects whose type is fixed when they are created. Their bytes are held privately: `key.bytes` returns a copy, so changing it never changes the key. A `PublicKey` cannot be passed to `sign`. A `PrivateKey` cannot be passed to `verify`. A `SecretKey` cannot verify a signed token. These mistakes are caught by the TypeScript types and checked again at runtime.

### `keys.secret(from?)`

```ts
keys.secret()                                // random 32 bytes
keys.secret(process.env.SEALTOK_SECRET!)       // random string of at least 32 characters, mapped with HKDF-SHA256
keys.secret(crypto.randomBytes(32))          // raw Buffer, exactly 32 bytes
```

| Input | Result |
|---|---|
| none | 32 random bytes from `crypto.randomBytes` |
| `string` of 32+ characters | `HKDF-SHA256(ikm = string, salt = empty, info = "sealtok/v1/secret", 32 bytes)` |
| `string` of fewer than 32 characters | throws `TypeError` |
| `Buffer` of exactly 32 bytes | copied as is |
| `Buffer` of any other length | throws `TypeError` |

Deriving a key from the same string always gives the same key, so every instance that reads the same environment variable can verify every other instance's tokens.

> **A string secret must already be random**, for example the output of `openssl rand -base64 32`. HKDF does not slow down guessing, so a password a person chose is only as strong as the password. For those, use `keys.fromPassword`.

### `keys.fromPassword(password, salt, options?)`

```ts
const key = await keys.fromPassword(process.env.APP_PASSWORD!, process.env.APP_SALT!)
```

Stretches a human-chosen password with scrypt, a memory-hard function, so every guess costs real memory and time. The default cost is `N = 2^17, r = 8, p = 1` (about 128 MB and a fraction of a second, once). Pass `{ N, r, p }` to change it. The salt must be at least 16 bytes, unique to your application and stored next to the configuration; it does not need to be secret. Derive the key once at startup and reuse it: `sign` and `verify` do not pay the scrypt cost.

### `keys.pair(kind?)`

```ts
const { privateKey, publicKey } = await keys.pair()        // Ed25519
const { privateKey, publicKey } = await keys.pair('pq')    // ML-DSA-65, Node ≥ 24.7
```

### `keys.publicOf(privateKey)`

Recomputes the public key from a private key. You only need to store the private key.

### `keys.export(key)` / `keys.import(string)`

```ts
const str = keys.export(privateKey)   // "stk_ed_sk_…"
const key = keys.import(str)
```

| Prefix | Key | Bytes |
|---|---|---|
| `stk_sk_` | secret | 32 |
| `stk_ed_sk_` | Ed25519 private | 32 |
| `stk_ed_pk_` | Ed25519 public | 32 |
| `stk_pq_sk_` | ML-DSA-65 private (seed) | 32 |
| `stk_pq_pk_` | ML-DSA-65 public | 1952 |

The body after the prefix is base64url. `import` checks the prefix and the length and throws `TypeError('Unknown key format')` or `TypeError('Invalid … key length')` when they do not match. The prefix makes leaked keys easy to recognize in logs and in secret scanners.

Store exported keys in a secret manager or an environment variable. Never commit them.

## Signing

```ts
const token = await sign(payload, key, options?)
```

`payload` is any JSON-serializable object. It is stored in the token as `data` and returned by `verify`. `key` is a `SecretKey` or a `PrivateKey`.

| Option | Type | Default | Effect |
|---|---|---|---|
| `expiresIn` | `string \| number` | `'1h'` | Sets `exp`. A string with a unit (`'30s'`, `'15m'`, `'12h'`, `'7d'`, `'2w'`, `'1y'`) or a number of **seconds** (`3600` = one hour). |
| `notBefore` | `string \| number` | none | Sets `nbf` relative to now. The token is rejected until then. |
| `issuer` | `string` | none | Sets `iss`. |
| `audience` | `string \| string[]` | none | Sets `aud`. Values must be non-empty and must not contain `\0`. |
| `subject` | `string` | none | Sets `sub`. |
| `jti` | `string \| () => string \| false` | random UUID | Token ID, used to revoke a single token. `false` leaves it out (saves 39 bytes). |
| `format` | `'binary' \| 'protobuf'` | `'binary'` | How claims are encoded. `binary` is the default and slightly smaller. Both formats carry payloads of any size up to `maxPayloadSize`. |
| `maxTokenLength` | `number` (chars) | `262144` | Refuse to create a longer token. The default matches `verify`, so every token `sign` creates can be verified with default options. |

`iat` (issued at) is always set. Time units are case-insensitive. A number is seconds, as in JWT: `expiresIn: 60` is one minute. (In 1.x a number meant milliseconds.)

```ts
await sign({ role: 'admin' }, key, {
  expiresIn: '15m',
  issuer: 'auth.example.com',
  audience: ['api', 'admin'],
  subject: 'user-42',
})
```

## Verifying

```ts
const data = await verify(token, key, options?)
```

`key` is a `SecretKey` or a `PublicKey`. Verification runs these steps in order and stops at the first failure:

1. **Length**: reject a token longer than `maxTokenLength` before decoding anything.
2. **Algorithm**: read the 3-byte header and reject the token if its algorithm does not match the key type.
3. **Cryptography**: decrypt and authenticate (AES-GCM, with the header as AAD), or check the signature over header and body.
4. **Decode** the claims. The header inside the body must match the outer header.
5. **Claims**: `iss`, `aud`, `exp`, `nbf`, `maxAge`.
6. **Revocation**, if a `revocationStore` is given.

| Option | Type | Default | Effect |
|---|---|---|---|
| `issuer` | `string \| string[]` | none | `iss` must be one of these. |
| `audience` | `string \| string[]` | none | At least one `aud` value must match. |
| `clockTolerance` | `number` (seconds) | `0` | Grace period for `exp` and `nbf` to absorb clock skew between servers. |
| `maxAge` | `string \| number` | none | Reject tokens whose `iat` is older than this, even if `exp` is later. |
| `requireExpiration` | `boolean` | `true` | Reject tokens without `exp`. Tokens from `sign` always have one. |
| `maxTokenLength` | `number` (chars) | `262144` | Reject longer tokens before decoding. |
| `complete` | `boolean` | `false` | Return `{ header, payload, signature, raw }` instead of only the data. |
| `schema` | Standard Schema | none | Check the payload's shape (see [below](#checking-the-payload-shape)). |
| `revocationStore` | store | none | Check revocation after every other check passes. |
| `skipRevocationCheck` | `boolean` | `false` | Skip the store for this call. |
| `identifierConfig` | `IdentifierConfig` | store's config | Override how revocation identifiers are read for this call. |
| `onRevoked` | `(token) => void` | none | Called just before `TokenRevokedError` is thrown. |

```ts
const full = await verify(token, key, { complete: true })
full.header    // { version: 'v2', purpose: 'local', format: 'binary' }
full.payload   // { iss, sub, aud, exp, nbf, iat, jti, data }
```

### Checking the payload shape

Pass any [Standard Schema](https://standardschema.dev) (Zod, Valibot, ArkType and others). The payload is checked after the signature, and `verify` returns the schema's output type, with its defaults and transforms applied:

```ts
import { z } from 'zod'
const User = z.object({ id: z.number(), role: z.enum(['admin', 'user']) })

const user = await verify(token, key, { schema: User })   // typed as { id: number; role: 'admin' | 'user' }
```

A genuine token with the wrong shape throws `SchemaError` (`INVALID_PAYLOAD`) with an `issues` list. sealtok has no dependency on any schema library. The option also works in `sealtok/web` and the middleware (where it answers 401).

`key` can also be a list of keys for rotation (see [Key rotation](#key-rotation)).

Encrypted tokens sealed with the legacy `v1.local` label are also accepted by a secret key; the encryption is identical.

## Inspecting

```ts
const { header, payload } = inspect(token)
```

`inspect` reads a **signed** token's claims without checking the signature. Use it for logging, debugging, or to pick a key by `iss` before you verify. **Never base a decision on what it returns.** Anyone can create a token that `inspect` accepts.

Encrypted tokens cannot be inspected; `inspect` throws `InvalidTokenError`. A malformed token throws `MalformedTokenError` (a subclass of it) after work that grows linearly with its size.

## Errors

Every error extends `SealtokError`, which has a stable `code`.

| Class | `code` | When | Extra fields |
|---|---|---|---|
| `MalformedTokenError` | `MALFORMED_TOKEN` | Not a well-formed token: bad base64, header, length or payload bytes | |
| `ClaimError` | `INVALID_CLAIM` | Genuine token, but wrong `iss` or `aud`, or no `exp` | `claim`: `'iss'`, `'aud'` or `'exp'` |
| `InvalidTokenError` | `INVALID_TOKEN` | Parent class of the two above (catch it to handle both); also missing-key configuration errors | |
| `InvalidSignatureError` | `INVALID_SIGNATURE` | Wrong key: the signature does not match the public key, or the secret cannot open the token (wrong secret or tampered ciphertext) | |
| `AlgorithmMismatchError` | `ALGORITHM_MISMATCH` | The token's algorithm does not belong to the key type | |
| `TokenExpiredError` | `TOKEN_EXPIRED` | `exp` + `clockTolerance` has passed, or `maxAge` has been exceeded | `expiredAt: Date` |
| `TokenNotBeforeError` | `TOKEN_NOT_BEFORE` | `nbf` − `clockTolerance` is still in the future | `notBefore: Date` |
| `SchemaError` | `INVALID_PAYLOAD` | The payload does not match the `schema` option | `issues`: `{ message, path? }[]` |
| `TokenReusedError` | `TOKEN_REUSED` | A spent refresh token was used again; the session is now revoked | `sessionId` |
| `TokenRevokedError` | `TOKEN_REVOKED` | The revocation store reports the token as revoked | `jti`, `revokedAt`, `reason` |

`keys.*`, `sign` and `verify` throw a plain `TypeError` when they are called with a key of the wrong type or with invalid input such as a short secret.

```ts
import { SealtokError, TokenExpiredError } from 'sealtok'

try {
  const data = await verify(token, key)
} catch (err) {
  if (err instanceof TokenExpiredError) return res.status(401).json({ error: 'expired', at: err.expiredAt })
  if (err instanceof SealtokError) return res.status(401).json({ error: err.code })
  throw err   // a bug, not a bad token
}
```

To avoid giving attackers hints, reply with one generic 401 and log `err.code` on the server.

## Frameworks

`sealtok/middleware` checks the token of each request in Express, Fastify, Koa, Hono and any Fetch-API handler (Next.js route handlers, Bun, Deno). It has no framework dependency and adds under 3 KB.

```ts
import { expressAuth, fastifyAuth, koaAuth, honoAuth, withAuth } from 'sealtok/middleware'

// Express: the payload is req.auth
app.get('/me', expressAuth(key), (req, res) => res.json(req.auth))

// Fastify: the payload is request.auth
app.get('/me', { preHandler: fastifyAuth(key) }, async (request) => request.auth)

// Koa: the payload is ctx.state.auth
app.use(koaAuth(key))

// Hono: the payload is c.get('auth')
app.use('/api/*', honoAuth(key))

// Next.js App Router (app/api/me/route.ts), Bun.serve, Deno.serve
export const GET = withAuth(key, async (req, auth) => Response.json(auth))
```

The token is read from `Authorization: Bearer <token>`, then from a cookie if you name one. A missing or invalid token gets `401`, and a token refused by `authorize` gets `403`, both with a JSON body (`{ error, message }`) and an RFC 6750 `WWW-Authenticate` header, before your handler runs.

| Option | Default | Effect |
|---|---|---|
| `cookie` | none | Also read the token from this cookie when the request has no Bearer token. A Bearer token wins when both are present. |
| `optional` | `false` | Let requests without a token through with `auth` undefined. A bad token still gets `401`. |
| `property` | `'auth'` | Where the payload is stored (`req.user`, `ctx.state.user`, `c.get('user')`, …). |
| `authorize` | none | `(auth) => boolean \| Promise<boolean>`, run after the token is verified, for roles or ownership. `false` answers `403 insufficient_scope`; an exception is passed on as a server error. |
| `complete` | `false` | Store the whole decoded token (`{ header, payload }`) so `sub`, `exp`, `jti` and `aud` are available, not only your data. |
| `getToken` | none | `(header) => string \| undefined`: read the token from anywhere else, such as `header('x-api-key')`. |
| any `verify` option | | `issuer`, `audience`, `maxAge`, `revocationStore`, … are passed to `verify`. |

Options are checked once, when the middleware is created: a wrong key type throws a `TypeError` at startup instead of failing every request. The payload type can be given, and `authorize` is checked against it:

```ts
type User = { userId: string; role: 'admin' | 'user' }
app.delete('/users/:id', expressAuth<User>(key, { authorize: (u) => u.role === 'admin' }), handler)
```

`authenticate(header, key, options?)` is the framework-free core: it returns the payload or throws `AuthError` (`status` 401 or 403, `challenge`, `body`), for adapters of your own.

## Sharing public keys between services

One service signs; others verify with its public keys, fetched from a URL. Rotation then needs no redeploy of the verifiers.

```ts
// Issuer: serve the key set (newest first)
app.get('/.well-known/sealtok-keys', (req, res) => res.json(keys.toKeySet([currentPublic, previousPublic])))

// Verifiers: anywhere a key is accepted
const issuerKeys = remoteKeys('https://auth.example.com/.well-known/sealtok-keys')
const user = await verify(token, issuerKeys)
app.use(expressAuth(issuerKeys))
```

- The set is cached for `ttl` seconds (default 300). Concurrent first requests share one fetch.
- A token signed by a key not in the cache triggers one refetch, at most every `minRefresh` seconds (default 30), so a new key is picked up quickly while forged tokens cannot flood the endpoint.
- If the endpoint is down or slow (`timeout`, default 5 s), the last good set keeps working, and a failed request is not retried for `minRefresh` seconds. A healthy set is always refetched once `ttl` passes.
- Only `https://` URLs, and redirects are refused, so nobody on the network can swap the keys. `allowInsecure: true` permits `http://` for local development only.
- Only public keys are allowed in a set; `toKeySet` and `remoteKeys` both refuse anything else. Publishing an empty set (`toKeySet([])`) withdraws every key: nothing verifies until a new key appears.
- Options: `ttl`, `minRefresh`, `timeout`, `headers`, `fetch`, `allowInsecure`. `sealtok/web` has the same `remoteKeys` (Ed25519 keys).

## Edge and browsers

`sealtok/web` runs on WebCrypto alone, with no Node APIs: Cloudflare Workers, Vercel Edge, Deno, Bun and browsers. It writes the same tokens as the Node entry, so you can sign on one side and verify on the other.

```ts
import { sign, verify, keys } from 'sealtok/web'

const key = await keys.import(env.SEALTOK_KEY)   // a string from keys.export(), Node or web
const user = await verify(request.headers.get('authorization')!.slice(7), key)
```

Differences from the Node entry:

- Key functions are async (`await keys.secret(str)`, `await keys.import(str)`), because WebCrypto is.
- Secret keys and Ed25519 only. ML-DSA-65 needs the Node entry.
- Binary format only (the default). Revocation stores and sessions stay on Node.
- **No revocation check.** `sealtok/web` verifies signature and claims only, so a token revoked on Node (logout, reuse, `revokeAllForUser`) still passes at the edge until it expires. Keep access tokens short (`accessTtl` is 15 minutes by default), or check revocation with a Node service behind the edge.

The same middleware works on the edge, with the same options as [`sealtok/middleware`](#frameworks):

```ts
import { honoAuth, withAuth } from 'sealtok/web'

app.use('/api/*', honoAuth(key, { authorize: (u) => u.role === 'admin' }))   // Hono on Workers, Deno, Bun
export const GET = withAuth(key, async (req, user) => Response.json(user))      // Next.js edge route
```

The types of `sealtok/web` do not need `@types/node`.

`keys.secret(str)` derives the same key from the same string on both sides.

## Revocation

A token is valid until it expires. Revocation lets you reject one earlier, for example on logout, after a password change, or when a device is stolen.

```ts
import { MemoryStore, RevocationManager } from 'sealtok'

const store = new MemoryStore()
const revocation = new RevocationManager({ store })

// Every token has a jti (a random UUID), so it can be revoked on its own
const token = await sign({ userId: 'u1', sessionId: 's1' }, key)

// Logout: revoke a token you have already verified
await revocation.revokeToken(await verify(token, key, { complete: true }), 'logout')

// Verification now fails
await verify(token, key, { revocationStore: store })   // throws TokenRevokedError
```

### What can be revoked

| Method | Revokes | Needs |
|---|---|---|
| `revokeToken(token, reason?, verifyOptions?)` | that one token | a `jti` claim |
| `revokeTokenFlexible(token, identifierConfig?, reason?, verifyOptions?)` | token, user, session or composite key, whichever the token yields | any identifier |
| `revokeUser(userId, reason?)` | every token issued to that user up to now (by `iat`); tokens issued later are valid, so the user can sign in again | |
| `unrevokeUser(userId)` | undoes `revokeUser` | |
| `revokeSession(sessionId, reason?)` | every token of that session | |

Other methods: `isRevoked(jti)`, `isUserRevoked(userId, iat?)`, `isSessionRevoked(sessionId)`, `getRevokedTokensForUser(userId)`, `checkRevoked(decodedToken)`, `cleanup()`, `startAutoCleanup(ms?)`, `stopAutoCleanup()`, `disconnect()`, `getStore()`, `extractIdentifiers(payload, config?)`. `createRevocationManager(store, options?)` is a shortcut for the constructor.

> **Only verified tokens are revoked.** Pass the result of `verify(token, key, { complete: true })`, or pass the string together with verify options (`{ secret }` or `{ publicKey, algorithms }`) and it is verified first. A string without verify options is refused, so a forged token sent to a logout endpoint cannot revoke someone else's jti, user or session.

> **Blocking an account is not token revocation.** `revokeUser` ends the sessions a user has now. To keep someone out for good, check your own account status when they sign in.

### Stores

| Store | Persistence | Shared across instances | Peer dependency |
|---|---|---|---|
| `MemoryStore` | process memory | no | none |
| `SQLiteStore` | a file, or `:memory:` | instances on one host | `better-sqlite3` ≥ 11 |
| `RedisStore` | Redis, with TTLs | yes | `ioredis` ≥ 5 |

```ts
new MemoryStore()

new SQLiteStore({ database: './revocations.db' })   // or { memory: true }, or { connection: existingDb }

new RedisStore({ url: 'redis://localhost:6379' })   // or { host, port, password, db }, or { client: existingIoredis }
```

Options shared by every store:

| Option | Default | Effect |
|---|---|---|
| `expiryGraceSeconds` | `300` | A revocation is kept this long after the token's `exp`. **Set it to at least the largest `clockTolerance` you pass to `verify`**, or a revoked token is accepted again for a short time after it expires. |
| `sessionRevocationTtl` | `2592000` (30 days) | How long a `revokeUser` or `revokeSession` lasts in every store; `cleanup()` then deletes it. Make it at least your longest token lifetime. |
| `autoCleanupInterval` | `60000` ms | How often expired entries are pruned. `0` turns it off. |
| `keyPrefix` | `'sealtok:revoke:'` | Redis key prefix. |
| `identifierConfig` | default chain | How identifiers are read from tokens (see below). |
| `debug` | `false` | Log store operations to the console. |

Call `await store.disconnect()` on shutdown so SQLite and Redis connections and cleanup timers do not keep the process alive. A Redis client or SQLite connection you passed in yourself is left open.

### Where identifiers come from

When a token is verified, the store looks for identifiers in its claims. Registered claims (`sub`, `jti`) are read first, then the `data` you signed.

- **User ID**: `userIdPath` if set, otherwise the first match in `sub`, `userId`, `uid`, `user_id`, `accountId`, `memberId`, `id`, `data.userId`, `data.uid`, `data.user_id`, `data.accountId`, `data.id`, `user?.id`, `account?.userId`. Override this list with `fallbackChain`.
- **Session ID**: `sessionIdPath` if set, otherwise `sessionId`, `session_id`, `sid`, `session`, `data.sessionId`, `data.sid`.
- **Token ID**: the `jti` claim.

```ts
new MemoryStore({
  identifierConfig: {
    userIdPath: 'user.id',                         // dot path into the payload
    sessionIdPath: 'auth.session',
    compositeKey: { fields: ['tenantId', 'userId'], separator: ':' },
    fallbackChain: ['sub', 'data.accountId'],
    extractIdentifiers: (payload) => ({ userId: String((payload as any).data?.uid) }),  // full control
  },
})
```

A composite key lets you revoke a combination, for example one user inside one tenant. Field values are joined with `separator` (default `':'`), so make sure the values cannot contain it.

See [`examples/revocation.mts`](examples/revocation.mts) for a runnable version.

## Sessions and refresh tokens

`createSessions` gives you short-lived access tokens and long-lived refresh tokens, with rotation and reuse detection built in.

```ts
import { createSessions, SQLiteStore, keys } from 'sealtok'

const sessions = createSessions({
  key: keys.secret(process.env.SEALTOK_SECRET!),
  store: new SQLiteStore({ database: './sessions.db' }),
  accessTtl: '15m',   // default
  refreshTtl: '30d',  // default
})

const { access, refresh, sessionId } = await sessions.issue({ userId: 42 }, { subject: 'user-42' })
const user = await sessions.verify(access)          // { userId: 42, sid: sessionId }
const next = await sessions.refresh(refresh)        // a new pair; the old refresh token is now spent
await sessions.revoke(sessionId)                    // log this session out everywhere
```

- **Each refresh token works once.** `refresh()` marks it used in the store with one atomic step (`INSERT OR IGNORE` in SQLite, `SET NX` in Redis), so two requests racing with the same token cannot both win.
- **Reuse means theft.** If a spent refresh token comes back, `refresh()` throws `TokenReusedError` (`TOKEN_REUSED`) and revokes the whole session: the attacker and the real user are both logged out, and the user signs in again.
- **Tokens cannot be swapped.** Refresh tokens carry their own audience. `verify` and the middleware refuse them unless you ask for that audience, so a refresh token never works as an access token, and the other way round.
- **Revoking a user ends their refreshes too.** `revokeAllForUser` (and composite revocations) are checked on refresh, not only on access tokens.
- `sid` is managed for you: a payload with `sid`, `sessionId`, `session_id` or `session` is refused by `issue()`. `refreshTtl` may not exceed the store's `sessionRevocationTtl` (30 days by default), so a revoked session cannot outlive its marker.
- Access tokens carry `sid`, so the normal revocation check (`verify(token, key, { revocationStore })`, or the middleware) also sees a revoked session.
- `verifyKey` takes a key list for [rotation](#key-rotation). With an Ed25519 or ML-DSA key, the public key is used to verify by default.

Use SQLite or Redis when more than one process handles refreshes; `MemoryStore` only sees its own process.

## Token format

A token has two base64url parts joined by a dot:

```
encrypted:  base64url(header) . base64url(iv ‖ ciphertext ‖ tag)
signed:     base64url(header ‖ body) . base64url(signature)
```

The 3-byte header holds the version (`01`/`02`/`03`), the purpose (`01` local, `02` public) and the format (`01` binary, `02` protobuf). Encrypted tokens use it as AES-GCM additional authenticated data. Signed tokens include it in the signed bytes. Changing any header byte makes the token invalid.

The body is either a compact tag-length-value encoding (`binary`) or a small protobuf-style encoding (`protobuf`) of `iss`, `sub`, `aud`, `exp`, `nbf`, `iat`, `jti` and the JSON-encoded `data`. Both decoders check every length against the buffer and finish in time linear in the input.

The [wiki page on the token format](https://github.com/onurege3467/sealtok/wiki/Token-Format) has the byte-level layout.

## Security model

What sealtok guarantees:

- **Authenticity.** Nobody without the key can create a token that `verify` accepts or change one byte of an existing token.
- **Confidentiality** of encrypted tokens. Nobody without the secret can read their payload.
- **Algorithm binding.** The key type decides the algorithm. Algorithm-swap and `none` attacks do not apply.
- **No key material in tokens.** Keys never travel inside a token.
- **Bounded work on untrusted input.** Oversized tokens (> 256 KB by default) are rejected before decoding, and decoders never loop or recurse without bound.
- **Strict time claims.** Tokens without `exp` are rejected by default.
- **Key hygiene.** String secrets must be at least 32 random characters; passwords go through scrypt with `keys.fromPassword`. Keys are frozen objects and their bytes cannot be changed from outside.

What it does not do:

- **Hide signed payloads.** Anyone holding a `v1.public` or `v3.public` token can read its claims. Use a secret key for private data.
- **Prevent replay** inside the validity window. Keep `expiresIn` short and use revocation where it matters.
- **Store keys safely for you.** Keep them in a secret manager, and rotate them by verifying with the old and new key during the switch.
- **Make plain `inspect()` output trustworthy.** It is unverified.

AES-256-GCM is considered quantum-resistant (Grover's algorithm only halves its effective strength). Ed25519 is not. Use `keys.pair('pq')` when signatures must be too.

The project went through a full security audit in December 2026. Every finding is fixed and has a regression test in [`tests/audit-regressions.test.ts`](tests/audit-regressions.test.ts). Report vulnerabilities privately through GitHub's security advisories for this repository.

## Performance

`npm run benchmark` on Node 26.4 (10-core machine), one call at a time on one core (`threads: false`), with a 5-field payload:

| Operation | ops/s |
|---|---:|
| `sign` secret (AES-256-GCM) | 308,172 |
| `verify` secret (AES-256-GCM) | 364,394 |
| `sign` Ed25519 | 61,530 |
| `verify` Ed25519 | 27,636 |
| `verify` Ed25519, protobuf format | 27,943 |
| `inspect` | 1,091,860 |
| `sign` ML-DSA-65 | 2,583 |
| `verify` ML-DSA-65 | 13,832 |

Every cryptographic primitive is native `node:crypto`. Each key prepares its `KeyObject` once and reuses it, which made encrypted tokens about three times faster in 1.1 (from ~89k/~94k ops/s); 1.3 added another third with an allocation-free binary codec and a pooled IV source. Ed25519 and ML-DSA-65 run at the speed of `node:crypto` itself, so their numbers are what the algorithms cost on one core.

### Compared with JWT libraries

Same machine (Node 26.4), same 5-field payload, one call at a time on one core, sealtok 1.3.0, `jose` 6.3.0, `jsonwebtoken` 9.0.3:

| Token | Library | sign ops/s | verify ops/s | Length |
|---|---|---:|---:|---:|
| Secret key, **encrypted** | **sealtok** | **375k** | **392k** | **245** |
| | `jose` (JWE `dir` + `A256GCM`) | 53k | 65k | 299 |
| Secret key, signed only (payload readable) | `jsonwebtoken` (HS256) | 70k | 55k | 299 |
| | `jose` (HS256) | 50k | 57k | 299 |
| Ed25519, signed | **sealtok** | **62k** | **27k** | **294** |
| | `jose` (EdDSA) | 36k | 19k | 326 |

An encrypted sealtok token is about 5× faster to make and 7× faster to check than a signed-only HS256 JWT, which does not hide its payload. With several calls in flight, sealtok's Ed25519 numbers rise further ([next section](#using-several-cores)). The comparison script is in [`benchmarks/compare.mjs`](benchmarks/compare.mjs).

### Using several cores

Ed25519 and ML-DSA-65 `sign` and `verify` run on Node's thread pool, so concurrent calls spread over several cores and never block the event loop. With 64 calls in flight (10-core machine):

| Operation | one thread (`threads: false`) | thread pool, 4 threads | `UV_THREADPOOL_SIZE=10` |
|---|---:|---:|---:|
| `sign` Ed25519 | 62k | 205k | 221k |
| `verify` Ed25519 | 28k | 91k | 122k |
| `sign` ML-DSA-65 | 2.6k | 8.7k | 13.7k |
| `verify` ML-DSA-65 | 14k | 45k | 67k |

Handing work to a thread costs a few microseconds, so a lone Ed25519 call is about 30% slower. If you sign one token at a time and want the lowest latency, call `configure({ threads: false })` once at startup. The pool has 4 threads by default; set `UV_THREADPOOL_SIZE` (before Node starts) to your core count to use them all. AES-256-GCM always runs on the calling thread: at about 4 µs per token, moving it would cost more than it saves. To spread AES over every core, run one process per core (`node:cluster`, PM2).

With a revocation store, all lookups for one token run at the same time, which costs one Redis round trip instead of up to five.

## Recipes

### Express middleware

```ts
import { verify, keys, SealtokError } from 'sealtok'

const key = keys.secret(process.env.SEALTOK_SECRET!)

export async function auth(req, res, next) {
  const token = req.headers.authorization?.replace(/^Bearer /, '')
  if (!token) return res.sendStatus(401)
  try {
    req.user = await verify(token, key, { audience: 'api', clockTolerance: 5 })
    next()
  } catch (err) {
    if (err instanceof SealtokError) return res.sendStatus(401)
    next(err)
  }
}
```

### Access and refresh tokens

Use [`createSessions`](#sessions-and-refresh-tokens): it handles rotation, reuse detection and logout. To build it yourself, give the two tokens different audiences so neither is accepted in place of the other, and check revocation on refresh.

### Issuer and verifier on different services

```ts
// auth service: the only holder of the private key
const priv = keys.import(process.env.SEALTOK_PRIVATE_KEY!)
const token = await sign({ uid }, priv, { issuer: 'auth' })

// any other service: holds only the public key
const pub = keys.import(process.env.SEALTOK_PUBLIC_KEY!)
await verify(token, pub, { issuer: 'auth' })
```

### Key rotation

Pass a list of keys; they are tried in order, so put the current key first. A list can mix secret and public keys.

```ts
const current = keys.secret(process.env.SEALTOK_SECRET!)
const previous = keys.secret(process.env.SEALTOK_SECRET_OLD!)

const data = await verify(token, [current, previous])
app.use(expressAuth([current, previous]))   // the middleware takes the same list
```

Only a wrong key moves on to the next one. If a key matches but the token is expired or has the wrong audience, that error is thrown straight away.

Sign with the new key only. Remove the old key once the longest token lifetime has passed.

### Cookies

Encrypted and Ed25519 tokens fit easily in a cookie. Set `HttpOnly`, `Secure` and `SameSite`. ML-DSA tokens (~4.6 KB) can exceed the 4 KB cookie limit, so send them in the `Authorization` header.

## API reference

```ts
// Functions
sign<T>(payload: T, key: SecretKey | PrivateKey, options?: SignOptions): Promise<string>
verify<T>(token: string, key: VerifyingKeys, options?: VerifyOptions): Promise<T>
verify<T>(token: string, key: VerifyingKeys, options: VerifyOptions & { complete: true }): Promise<DecodedToken<T>>
verify(token: string, key: VerifyingKeys, options: VerifyOptions & { schema: S }): Promise<InferOutput<S>>
// VerifyingKeys: a SecretKey or PublicKey, a list of them (rotation), or remoteKeys(url)
inspect<T>(token: string): DecodedToken<T>

// Keys
keys.secret(from?: string | Buffer): SecretKey
keys.fromPassword(password: string, salt: string | Buffer, options?: { N?, r?, p? }): Promise<SecretKey>
keys.pair(kind?: 'ed25519' | 'pq'): Promise<{ privateKey: PrivateKey; publicKey: PublicKey }>
keys.publicOf(key: PrivateKey): PublicKey
keys.export(key: AnyKey): string
keys.import(str: string): AnyKey
configure(options: { threads?: boolean }): void   // threads: true by default
keys.toKeySet(publicKeys): { keys: string[] }
remoteKeys(url, { ttl?, minRefresh?, timeout?, headers?, fetch?, allowInsecure? }): KeyProvider   // usable wherever a key is

// sealtok/middleware
expressAuth(key, options?)   fastifyAuth(key, options?)   koaAuth(key, options?)   honoAuth(key, options?)
withAuth(key, handler, options?)   authenticate(header, key, options?)   tokenFrom(header, options?)
AuthError, type AuthOptions

// Revocation
new MemoryStore(config?) / new SQLiteStore(config?) / new RedisStore(config?)
new RevocationManager({ store, identifierConfig?, debug? })
createRevocationManager(store, options?)

// Sessions
createSessions({ key, store, verifyKey?, accessTtl?, refreshTtl?, issuer?, audience? })

// Errors
SealtokError, InvalidTokenError, MalformedTokenError, ClaimError, InvalidSignatureError,
AlgorithmMismatchError, TokenExpiredError, TokenNotBeforeError, TokenRevokedError, TokenReusedError, SchemaError

// Types
KeyKind, SecretKey, PrivateKey, PublicKey, SigningKey, VerifyingKey, AnyKey,
SignOptions, VerifyOptions, DecodedToken, TokenPayload, TokenHeader,
IdentifierConfig, CompositeKeyConfig, RevocationStore

// sealtok/web: sign, verify, inspect, keys (async), same errors
// sealtok/advanced: AES256GCM, Ed25519, MLDSA65 (raw primitives)
VERSION   // '2.0.0'
```

The [wiki](https://github.com/onurege3467/sealtok/wiki) documents each of these in full.

## Migrating

### From sealtok 1.x to 2.0

Tokens are unchanged: 2.0 reads every 1.x token and 1.x reads 2.0 tokens. Check these changes:

| 1.x | 2.0 |
|---|---|
| A number in `expiresIn`, `notBefore` or `maxAge` meant **milliseconds** | It means **seconds**, as in JWT. `expiresIn: 3600000` now means 41 days: write `3600` or `'1h'`. Strings like `'15m'` are unchanged. |
| A wrong secret threw `InvalidTokenError` (`INVALID_TOKEN`) | It throws `InvalidSignatureError` (`INVALID_SIGNATURE`), the same as a wrong public key |
| `sign` added no `jti` unless you passed one | Every token gets a random UUID `jti`, so any token can be revoked. Pass `jti: false` for the old behaviour. |
| `performance.useBufferPool`, `performance.cacheValidations` | Removed (they had no effect since 1.1) |
| `import { AES256GCM, Ed25519, MLDSA65 } from 'sealtok'` | `from 'sealtok/advanced'` |
| Bad tokens and claim mismatches threw `InvalidTokenError` with code `INVALID_TOKEN` | Still `instanceof InvalidTokenError`, but now the subclasses `MalformedTokenError` (`MALFORMED_TOKEN`) and `ClaimError` (`INVALID_CLAIM`). Update checks on `err.code`. |
| A custom `RevocationStore` subclass | Gets a default `consume()` that is one-at-a-time inside one process. If several processes share your store, override `consume()` with an atomic check-and-mark (like SQLite's `INSERT OR IGNORE` or Redis `SET NX`), or two servers can both accept the same refresh token. |
| A refresh token from `createSessions` passed to plain `verify` | Refused with `ClaimError` unless `audience` includes `'sealtok:refresh'` |

If 1.x services verify tokens signed with the same key, a 1.x `verify` without `audience` does not know to refuse 2.0 refresh tokens. Roll out in this order:

1. Give access tokens an audience everywhere they are issued: `createSessions({ audience: 'api' })`, and `sign(…, { audience: 'api' })` for tokens you sign yourself.
2. Wait until every token issued without that audience has expired (your longest `expiresIn`), or replace those tokens.
3. Only then make the 1.x verifiers require it: `verify(token, key, { audience: 'api' })`. Requiring it earlier rejects the older tokens.

Also stop any 1.x process from running `cleanup()` on a SQLite database that 2.0 sessions use: 1.x cleanup can delete a session's logout marker early.

New in 2.0: [key lists for rotation](#key-rotation), [public keys shared over HTTP](#sharing-public-keys-between-services), [sessions with refresh tokens](#sessions-and-refresh-tokens), [payload schemas](#checking-the-payload-shape) (Zod, Valibot, ArkType), [`sealtok/web`](#edge-and-browsers) with edge middleware, and [framework middleware](#frameworks).

### From `webtoken`

`webtoken` has been withdrawn from npm and `sealtok` replaces it. Reissue tokens after you switch: compatibility with tokens issued by `webtoken` is not guaranteed.

| `webtoken` | `sealtok` |
|---|---|
| `createToken({ algorithm, secret, payload, expiresIn })` | `sign(payload, keys.secret(secret), { expiresIn })` |
| `createToken({ algorithm: 'v1.public', privateKey, … })` | `sign(payload, keys.import(…), …)` |
| `verifyToken(token, { secret })` | `verify(token, keys.secret(secret))` |
| `verifyToken(token, { publicKey })` | `verify(token, publicKey)` |
| `decodeToken(token)` | `inspect(token)` |
| `WebTokenError` | `SealtokError` |
| `algorithms: [...]` option | removed; the key decides |

### From JWT (`jsonwebtoken`, `jose`)

| JWT | sealtok |
|---|---|
| `jwt.sign(payload, secret, { expiresIn: '1h' })` (HS256) | `sign(payload, keys.secret(secret), { expiresIn: '1h' })`, which also encrypts |
| `jwt.sign(payload, privateKey, { algorithm: 'EdDSA' })` | `sign(payload, privateKey)` with `keys.pair()` |
| `jwt.verify(token, secret, { algorithms: ['HS256'] })` | `verify(token, key)`; no algorithms list needed |
| `jwt.decode(token)` | `inspect(token)` (signed tokens only) |
| `expiresIn: 3600` (seconds) | `expiresIn: 3600` or `'1h'`; numbers are seconds, as in JWT |
| `TokenExpiredError`, `JsonWebTokenError` | `TokenExpiredError`, `SealtokError` |

Your claims move from the top level into `data`. `verify` returns `data` directly, so application code usually does not change.

## History

sealtok did not start as a public package. It began in 2019 as a closed-source token engine for commercial and private projects, was developed privately for more than six years, and was opened up later.

| When | What happened |
|---|---|
| 2019 | Built as a private token engine for closed-source commercial work: AES-256-GCM encryption, Ed25519 signatures, and a compact binary format with a Protocol Buffers option, all in TypeScript. |
| 2020–2021 | Hardened as it matured: one `Token` API, benchmarks, strict TypeScript, faster buffer handling and safe concurrent token generation. |
| 2022 | Revocation added: in memory, on Redis for distributed systems and on SQLite for persistent storage. |
| 2023–2024 | Composite keys, configurable identifier paths and fallback chains made it work for multi-tenant apps. Version 1.0 was prepared at the end of 2024. |
| 2026 | Open-sourced on GitHub and npm as `webtoken`. |
| December 2026 | A security review of `webtoken` found serious flaws, so the package was withdrawn from npm. The engine was rebuilt with real signing keys, post-quantum ML-DSA-65 signatures and a three-function API, passed a full security audit, and was published as `sealtok`. |
| December 2026, 1.1 | A second review hardened it further: key bytes that cannot be changed from outside, `keys.fromPassword` (scrypt), unlimited field sizes in the binary format, a stricter protobuf decoder, and user revocation that ends existing sessions without locking the account. Encrypted tokens became about three times faster. |
| December 2026, 1.2 | Matching size limits for signing and verifying, user and session revocations that expire in every store, a Redis client shared with the app that is no longer closed, and audience values that always decode exactly. Ed25519 and ML-DSA-65 now use several cores, three to five times faster under load. |
| December 2026, 1.3 | Faster again with the token format unchanged: encrypted tokens about a third quicker to make and to check, `inspect` about 60% quicker, and checks against a SQLite revocation store 2.7× faster. Releases now ship from CI with npm provenance. |
| 2.0 | Grown into a full auth toolkit: middleware for Express, Fastify, Koa, Hono and Fetch handlers; key rotation with key lists and public keys shared over HTTP; access and refresh token sessions that detect a reused refresh token; payload checks with any Standard Schema library; and `sealtok/web`, which runs on WebCrypto at the edge with the same tokens. Every token now gets a `jti`, errors are more precise, numbers in time options became seconds as in JWT, and the decoders are fuzz-tested. |

## FAQ

**Is this a JWT library?** No. The format is not JWT and is not compatible with JWT tools. The design follows PASETO's idea of one algorithm per version, with a smaller binary encoding.

**Can a frontend read the token?** An encrypted token cannot be read without the secret, so a browser cannot read it. A signed token can be read by anyone, including a browser.

**Is a number in `expiresIn` seconds or milliseconds?** Seconds, since 2.0, as in JWT: `expiresIn: 60` is one minute. In 1.x it was milliseconds, so check numeric values when you upgrade. Strings such as `'15m'` mean the same in both.

**Does it work in browsers, Deno or Bun?** Yes, through [`sealtok/web`](#edge-and-browsers) (secret keys and Ed25519). The main entry needs `node:crypto`; Bun runs it too.

**How large can a payload be?** The finished token may be at most `maxTokenLength` characters (256 KB by default), and `sign` and `verify` use the same default, so about 190 KB of encoded claims. In the `binary` format a field of 64 KB or more uses a longer length prefix, and fields below that are encoded exactly as before. Keep tokens small anyway: they travel with every request.

**Do I need `protobufjs`?** No. The protobuf format has its own small built-in codec.

**What about Edge runtimes?** Use [`sealtok/web`](#edge-and-browsers): Cloudflare Workers, Vercel Edge and Next.js middleware, with the same tokens and an edge middleware.

## Development

```bash
npm test             # vitest, 1,500 tests: every key kind × format × payload, tampering, time claims, fuzzed decoders, stores
npx tsc --noEmit     # type check
npm run benchmark    # ops/s on this machine: one core, then 64 calls in flight
npm run build        # dist/ (ESM + CJS)
```

CI runs the type check, tests and build on Node 20, 22 and 24 for every pull request and every push to `main`.

To release, bump the version and push the tag; GitHub Actions publishes to npm with a provenance attestation:

```bash
npm version patch            # or minor / major; also updates VERSION in src/index.ts
git push --follow-tags
```

## Requirements

Node.js ≥ 20 (≥ 24.7 for `keys.pair('pq')`). ESM and CommonJS are both supported.

## License

MIT
