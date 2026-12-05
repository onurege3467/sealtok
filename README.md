> **📝 Proje Hakkında / About This Project**
> 
> Bu proje, başlangıçta kapalı kaynak (closed-source) ve özel ticari kullanım için üretilmiş olup, daha sonra açık kaynak (open-source) olarak toplulukla paylaşılmıştır. 6 yılı aşkın bir geliştirme sürecinin ardından, genel kullanıma sunulmuştur.
>
> This project was originally developed for closed-source commercial and private use, and was later converted to open-source to be shared with the community. After more than 6 years of development, it has been released for public use.

---

# @onurege3467/webtoken

High-performance, secure, and type-safe alternative to JWT with encrypted payloads.

## Features

- **Encrypted Payloads**: Unlike JWT (which uses base64), payloads are encrypted with AES-256-GCM or signed with Ed25519
- **TypeScript Support**: Full auto-complete and type safety
- **Multiple Formats**: Binary (fastest) and Protocol Buffers (compatible)
- **Modern Algorithms**: AES-256-GCM (v1.local) and Ed25519 (v1.public)
- **Zero Dependencies**: No external dependencies for core functionality
- **Node.js 20+**: Optimized for modern Node.js versions

## Installation

```bash
npm install @onurege3467/webtoken
```

## Quick Start

```typescript
import { createToken, verifyToken } from '@onurege3467/webtoken'

// Create a token
const { token, expiresAt } = await createToken({
  format: 'binary',      // 'binary' (fast) or 'protobuf' (compatible)
  algorithm: 'v1.local', // 'v1.local' (encrypted) or 'v1.public' (signed)
  secret: process.env.TOKEN_SECRET!, // v1.local: 32-byte Buffer or >= 32-char string
  // privateKey: ed25519PrivateKey,  // v1.public: raw 32-byte key (Ed25519.generateKeyPair())
  payload: {
    userId: '123',
    role: 'admin',
    permissions: ['read', 'write']
  },
  expiresIn: '1h',       // Supports: '1s', '1m', '1h', '1d', '1w', '1y'
  issuer: 'my-app',
  audience: 'api-service',
})

// Token format (v2):
//   local:  base64url(header).base64url(AES-256-GCM(payload, aad=header))
//   public: base64url(header||payload).base64url(Ed25519 signature)
// The key is NEVER stored in the token.

// Verify a token
const decoded = await verifyToken(token, {
  secret: process.env.TOKEN_SECRET!,  // For v1.local
  // OR
  // publicKey: 'your-public-key', // For v1.public
  issuer: 'my-app',
  audience: 'api-service',
})

console.log(decoded.payload.data)
// { userId: '123', role: 'admin', permissions: ['read', 'write'] }
```

## Configuration Options

```typescript
interface WebTokenConfig<TPayload> {
  // Required
  format: 'binary' | 'protobuf'
  algorithm: 'v1.local' | 'v1.public' | 'v2.local'
  payload: TPayload
  expiresIn: number | string  // ms or '1h', '30m', etc.
  
  // Optional
  issuer?: string
  audience?: string | string[]
  subject?: string
  tokenId?: string | (() => string)
  issuedAt?: boolean | number | string
  notBefore?: number | string
  
  // Performance options
  performance?: {
    useBufferPool?: boolean    // Default: true
    maxPayloadSize?: number    // Default: 10MB
    cacheValidations?: boolean // Default: false
  }
  
  // Security options
  security?: {
    requireExpiration?: boolean
    maxClockSkew?: number      // seconds
    allowedAlgorithms?: string[]
  }
}
```

## Post-quantum signatures (`v3.public`)

`v3.public` signs with **ML-DSA-65** (NIST FIPS 204, NSA CNSA 2.0), resistant to quantum attacks on
elliptic curves. Needs Node >= 24.7 (`MLDSA65.isSupported()`); no extra dependencies.

```typescript
import { createToken, verifyToken, MLDSA65 } from '@onurege3467/webtoken'

const { privateKey, publicKey } = await MLDSA65.generateKeyPair() // 32-byte seed / 1952-byte public key
const { token } = await createToken({ format: 'binary', algorithm: 'v3.public', privateKey, payload: { userId: '1' }, expiresIn: '15m' })
await verifyToken(token, { publicKey, algorithms: ['v3.public'] }) // pin to PQ to block downgrade
```

| | `v1.public` (Ed25519) | `v3.public` (ML-DSA-65) |
|---|---|---|
| Quantum-safe | ❌ | ✅ |
| Signature / token | 64 B / ~0.3 KB | 3309 B / ~4.6 KB |

`v1.local` / `v2.local` (AES-256-GCM) are already considered quantum-resistant.
Header-only cookies may exceed 4 KB with `v3.public`; prefer the `Authorization` header.

## Upgrading from 1.x (security)

1.x had critical flaws: `v1.local` tokens carried their own AES key (anyone could decrypt *and forge* them)
and `v1.public` tokens were signed with a throwaway key (unverifiable). 2.0 requires `secret` / `privateKey`
in `createToken`; all 1.x tokens must be treated as untrusted and reissued.

## Verify Options

```typescript
interface VerifyOptions {
  secret?: string | Buffer      // For v1.local decryption
  publicKey?: string | Buffer   // For v1.public verification
  algorithms?: string[]         // Allowed algorithms
  issuer?: string | string[]    // Expected issuer(s)
  audience?: string | string[]  // Expected audience(s)
  clockTolerance?: number       // Seconds of clock skew to allow
  maxAge?: number | string      // Maximum token age
  requireExpiration?: boolean   // Reject tokens without exp (default: true)
  maxTokenLength?: number       // Max token length (default: 262144)
}
```

## Error Handling

```typescript
import { 
  TokenExpiredError, 
  TokenNotBeforeError,
  InvalidTokenError,
  InvalidSignatureError 
} from '@onurege3467/webtoken'

try {
  const decoded = await verifyToken(token, options)
} catch (error) {
  if (error instanceof TokenExpiredError) {
    console.log('Token expired at:', error.expiredAt)
  } else if (error instanceof TokenNotBeforeError) {
    console.log('Token not valid until:', error.notBefore)
  } else if (error instanceof InvalidSignatureError) {
    console.log('Invalid signature')
  }
}
```

## Formats

### Binary Format (Recommended)
- **Speed**: Ultra-fast encoding/decoding
- **Size**: Smallest payload size
- **Compatibility**: Node.js only

### Protocol Buffers Format
- **Speed**: Fast
- **Size**: Compact
- **Compatibility**: Cross-platform with protobuf support

## Algorithms

### v1.local (AES-256-GCM)
- Symmetric encryption
- Best for: Server-to-server communication
- Token contains encrypted payload

### v1.public (Ed25519)
- Asymmetric signatures
- Best for: Public verification scenarios
- Token contains signed payload + signature

## Performance

Benchmarks on Node.js 20 (Apple M1):

| Operation | Binary Format | Protocol Buffers |
|-----------|--------------|------------------|
| Create Token | ~50,000 ops/sec | ~30,000 ops/sec |
| Verify Token | ~60,000 ops/sec | ~35,000 ops/sec |
| Encrypt Payload | ~100,000 ops/sec | - |

## API Reference

### Core Functions

- `createToken(config)` - Create a new token
- `verifyToken(token, options)` - Verify and decode a token
- `decodeToken(token)` - Decode without verification (unsafe)

### Utilities

- `base64UrlEncode(buffer)` - Encode to base64url
- `base64UrlDecode(string)` - Decode from base64url
- `generateRandomBytes(size)` - Generate secure random bytes
- `parseTimeValue(value)` - Parse time string to ms

### Algorithms

- `AES256GCM` - AES-256-GCM encryption/decryption
- `Ed25519` - Ed25519 signing/verification

### Formats

- `BinaryFormat` - Binary encoding/decoding
- `ProtobufFormat` - Protobuf encoding/decoding

## License

MIT © Onur Ege
