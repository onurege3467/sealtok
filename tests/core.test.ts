import { describe, it, expect, beforeAll } from 'vitest'
import { createToken, verifyToken, decodeToken } from '../src/core/Token.js'
import { TokenExpiredError, TokenNotBeforeError, InvalidTokenError } from '../src/types/index.js'
import { AES256GCM, Ed25519, MLDSA65 } from '../src/algorithms/index.js'
import { BinaryFormat, ProtobufFormat } from '../src/formats/index.js'
import { randomBytes } from 'node:crypto'
const SECRET = randomBytes(32)

describe('WebToken', () => {
  describe('Token Creation and Verification', () => {
    it('should create and verify a v1.local token with binary format', async () => {
      const payload = { userId: '123', role: 'admin' }
      
      const { token, expiresAt, issuedAt } = await createToken({
        format: 'binary',
        algorithm: 'v1.local',
        secret: SECRET,
        payload,
        expiresIn: '1h',
        issuer: 'test-app',
      })
      
      expect(token).toBeDefined()
      expect(token).toContain('.')
      expect(expiresAt).toBeInstanceOf(Date)
      expect(issuedAt).toBeInstanceOf(Date)

      const decoded = await verifyToken<typeof payload>(token, { secret: SECRET, issuer: 'test-app' })
      expect(decoded.payload.data).toEqual(payload)
    })

    it('should create and verify a v1.public token', async () => {
      const payload = { userId: '456', permissions: ['read', 'write'] }
      const kp = await Ed25519.generateKeyPair()

      const { token } = await createToken({
        format: 'binary',
        algorithm: 'v1.public',
        privateKey: kp.privateKey,
        payload,
        expiresIn: '24h',
        issuer: 'auth-service',
        audience: 'api-gateway',
      })

      const decoded = await verifyToken<typeof payload>(token, { publicKey: kp.publicKey, audience: 'api-gateway' })
      expect(decoded.payload.data).toEqual(payload)
      expect(decodeToken(token).payload.iss).toBe('auth-service')
      expect(Ed25519.getPublicKeyFromPrivate(kp.privateKey)).toEqual(kp.publicKey)
    })

    it('should create token with protobuf format', async () => {
      const payload = { userId: '789', sessionId: 'abc123' }
      
      const { token } = await createToken({
        format: 'protobuf',
        algorithm: 'v1.local',
        secret: SECRET,
        payload,
        expiresIn: '30m',
      })
      
      expect(token).toBeDefined()
    })
  })

  describe('Token Expiration', () => {
    it('should reject expired token', async () => {
      const { token } = await createToken({
        format: 'binary',
        algorithm: 'v1.local',
        secret: SECRET,
        payload: { test: true },
        expiresIn: -1000, // Already expired
      })
      
      await expect(verifyToken(token, { secret: SECRET })).rejects.toThrow(TokenExpiredError)
    })
  })

  describe('Binary Format', () => {
    it('should encode and decode header correctly', () => {
      const header = { version: 'v1' as const, purpose: 'local' as const, format: 'binary' as const }
      const encoded = BinaryFormat.encodeHeader(header)
      const decoded = BinaryFormat.decodeHeader(encoded)
      
      expect(decoded).toEqual(header)
    })

    it('should encode and decode payload correctly', () => {
      const payload = {
        iss: 'test-issuer',
        sub: 'user-123',
        aud: ['audience1', 'audience2'],
        exp: Math.floor(Date.now() / 1000) + 3600,
        iat: Math.floor(Date.now() / 1000),
        data: { custom: 'data', nested: { value: 123 } },
      }
      
      const encoded = BinaryFormat.encodePayload(payload)
      const decoded = BinaryFormat.decodePayload(encoded)
      
      expect(decoded.iss).toBe(payload.iss)
      expect(decoded.sub).toBe(payload.sub)
      expect(decoded.aud).toEqual(payload.aud)
      expect(decoded.exp).toBe(payload.exp)
      expect(decoded.iat).toBe(payload.iat)
      expect(decoded.data).toEqual(payload.data)
    })

    it('should encode and decode complete token', () => {
      const header = { version: 'v1' as const, purpose: 'local' as const, format: 'binary' as const }
      const payload = {
        iss: 'test',
        exp: Math.floor(Date.now() / 1000) + 3600,
        data: { userId: '123' },
      }
      
      const encoded = BinaryFormat.encode(header, payload)
      const decoded = BinaryFormat.decode(encoded)
      
      expect(decoded.header).toEqual(header)
      expect(decoded.payload.iss).toBe(payload.iss)
      expect(decoded.payload.exp).toBe(payload.exp)
      expect(decoded.payload.data).toEqual(payload.data)
    })
  })

  describe('Protobuf Format', () => {
    it('should encode and decode header correctly', () => {
      const header = { version: 'v1' as const, purpose: 'public' as const, format: 'protobuf' as const }
      const encoded = ProtobufFormat.encodeHeader(header)
      const decoded = ProtobufFormat.decodeHeader(encoded)
      
      expect(decoded).toEqual(header)
    })

    it('should encode and decode payload correctly', () => {
      const payload = {
        iss: 'test-issuer',
        sub: 'user-456',
        exp: Math.floor(Date.now() / 1000) + 3600,
        data: { role: 'admin' },
      }
      
      const encoded = ProtobufFormat.encodePayload(payload)
      const decoded = ProtobufFormat.decodePayload(encoded)
      
      expect(decoded.iss).toBe(payload.iss)
      expect(decoded.sub).toBe(payload.sub)
      expect(decoded.exp).toBe(payload.exp)
      expect(decoded.data).toEqual(payload.data)
    })
  })

  describe('AES-256-GCM', () => {
    it('should encrypt and decrypt data correctly', async () => {
      const key = await AES256GCM.generateKey()
      const plaintext = Buffer.from('Hello, World! This is a secret message.')
      
      const encrypted = await AES256GCM.encrypt(plaintext, key)
      const decrypted = await AES256GCM.decrypt(encrypted, key)
      
      expect(decrypted.toString()).toBe(plaintext.toString())
    })

    it('should encrypt with additional authenticated data (AAD)', async () => {
      const key = await AES256GCM.generateKey()
      const plaintext = Buffer.from('Secret data')
      const aad = Buffer.from('header-data')
      
      const encrypted = await AES256GCM.encrypt(plaintext, key, aad)
      const decrypted = await AES256GCM.decrypt(encrypted, key, aad)
      
      expect(decrypted.toString()).toBe(plaintext.toString())
    })

    it('should fail to decrypt with wrong key', async () => {
      const key1 = await AES256GCM.generateKey()
      const key2 = await AES256GCM.generateKey()
      const plaintext = Buffer.from('Secret')
      
      const encrypted = await AES256GCM.encrypt(plaintext, key1)
      
      await expect(AES256GCM.decrypt(encrypted, key2)).rejects.toThrow()
    })
  })

  describe('Ed25519', () => {
    it('should generate key pair', async () => {
      const keyPair = await Ed25519.generateKeyPair()
      
      expect(keyPair.privateKey).toBeDefined()
      expect(keyPair.publicKey).toBeDefined()
      expect(keyPair.privateKey.length).toBe(32)
      expect(keyPair.publicKey.length).toBe(32)
    })

    it('should sign and verify data', async () => {
      const keyPair = await Ed25519.generateKeyPair()
      const data = Buffer.from('Message to sign')
      
      const signature = await Ed25519.sign(data, keyPair.privateKey)
      const valid = await Ed25519.verify(data, signature, keyPair.publicKey)
      
      expect(signature).toBeDefined()
      expect(signature.length).toBe(64)
      expect(valid).toBe(true)
    })

    it('should reject invalid signature', async () => {
      const keyPair1 = await Ed25519.generateKeyPair()
      const keyPair2 = await Ed25519.generateKeyPair()
      const data = Buffer.from('Message to sign')
      
      const signature = await Ed25519.sign(data, keyPair1.privateKey)
      const valid = await Ed25519.verify(data, signature, keyPair2.publicKey)
      
      expect(valid).toBe(false)
    })
  })

  describe('Configuration', () => {
    it('should handle various time formats', async () => {
      const timeFormats = ['1s', '1m', '1h', '1d', '7d', '30d']
      
      for (const expiresIn of timeFormats) {
        const { token } = await createToken({
          format: 'binary',
          algorithm: 'v1.local',
          secret: SECRET,
          payload: { test: expiresIn },
          expiresIn,
        })
        
        expect(token).toBeDefined()
      }
    })

    it('should include all claims in payload', async () => {
      const { token } = await createToken({
        format: 'binary',
        algorithm: 'v1.local',
        secret: SECRET,
        payload: { userId: '123' },
        expiresIn: '1h',
        issuer: 'test-issuer',
        audience: 'test-audience',
        subject: 'test-subject',
        tokenId: 'unique-token-id',
        issuedAt: true,
        notBefore: '0s',
      })
      
      expect(token).toBeDefined()
    })
  })

  describe('Security', () => {
    const base = { format: 'binary' as const, payload: { role: 'user' }, expiresIn: '1h' }

    it('does not embed the encryption key or plaintext in local tokens', async () => {
      const { token } = await createToken({ ...base, algorithm: 'v1.local', secret: SECRET })
      expect(Buffer.from(token.split('.')[0]!, 'base64url').length).toBe(3)
      expect(token).not.toContain(SECRET.toString('base64url'))
      await expect(verifyToken(token, { secret: randomBytes(32) })).rejects.toMatchObject({ code: "INVALID_SIGNATURE" })
      expect(() => decodeToken(token)).toThrow(InvalidTokenError)
    })

    it('rejects tampered local header (AAD-bound)', async () => {
      const { token } = await createToken({ ...base, algorithm: 'v1.local', secret: SECRET })
      const forged = Buffer.from([1, 1, 2]).toString('base64url') + '.' + token.split('.')[1]
      await expect(verifyToken(forged, { secret: SECRET })).rejects.toThrow()
    })

    it('rejects forged public token payloads and wrong keys', async () => {
      const kp = await Ed25519.generateKeyPair()
      const other = await Ed25519.generateKeyPair()
      const { token } = await createToken({ ...base, algorithm: 'v1.public', privateKey: kp.privateKey })
      await expect(verifyToken(token, { publicKey: other.publicKey })).rejects.toThrow()
      const body = Buffer.from(token.split('.')[0]!, 'base64url')
      body[body.length - 3] ^= 1
      await expect(verifyToken(body.toString('base64url') + '.' + token.split('.')[1], { publicKey: kp.publicKey })).rejects.toThrow()
    })

    it('enforces algorithm allow-list', async () => {
      const { token } = await createToken({ ...base, algorithm: 'v1.local', secret: SECRET })
      await expect(verifyToken(token, { secret: SECRET, algorithms: ['v1.public'] })).rejects.toThrow()
    })

    it('rejects weak secrets and missing keys', async () => {
      await expect(createToken({ ...base, algorithm: 'v1.local', secret: 'short' })).rejects.toThrow()
      await expect(createToken({ ...base, algorithm: 'v1.local' })).rejects.toThrow()
      await expect(createToken({ ...base, algorithm: 'v1.public' })).rejects.toThrow()
      const s = 'x'.repeat(32)
      const { token } = await createToken({ ...base, algorithm: 'v1.local', secret: s })
      expect((await verifyToken(token, { secret: s })).payload.data).toEqual({ role: 'user' })
    })

    it('rejects oversized tokens before decoding', async () => {
      await expect(verifyToken('a'.repeat(300_000) + '.b', { secret: SECRET })).rejects.toThrow(InvalidTokenError)
    })

    it('verifies protobuf tokens using the header format', async () => {
      const { token } = await createToken({ ...base, format: 'protobuf', algorithm: 'v2.local', secret: SECRET })
      expect((await verifyToken(token, { secret: SECRET })).payload.data).toEqual({ role: 'user' })
    })
  })

  describe.skipIf(!MLDSA65.isSupported())('Post-quantum v3.public (ML-DSA-65)', () => {
    const base = { format: 'binary' as const, payload: { role: 'admin' }, expiresIn: '1h' }

    it('generates FIPS 204 sized keys and derives the public key', async () => {
      const kp = await MLDSA65.generateKeyPair()
      expect(kp.privateKey.length).toBe(32)
      expect(kp.publicKey.length).toBe(1952)
      expect(MLDSA65.getPublicKeyFromPrivate(kp.privateKey)).toEqual(kp.publicKey)
    })

    it('creates and verifies tokens (binary + protobuf)', async () => {
      const kp = await MLDSA65.generateKeyPair()
      for (const format of ['binary', 'protobuf'] as const) {
        const { token } = await createToken({ ...base, format, algorithm: 'v3.public', privateKey: kp.privateKey, issuer: 'pq' })
        const d = await verifyToken(token, { publicKey: kp.publicKey, issuer: 'pq', algorithms: ['v3.public'] })
        expect(d.header.version).toBe('v3')
        expect(d.payload.data).toEqual({ role: 'admin' })
        expect(decodeToken(token).payload.iss).toBe('pq')
      }
    })

    it('rejects wrong key, tampering and algorithm downgrade', async () => {
      const kp = await MLDSA65.generateKeyPair()
      const other = await MLDSA65.generateKeyPair()
      const { token } = await createToken({ ...base, algorithm: 'v3.public', privateKey: kp.privateKey })
      await expect(verifyToken(token, { publicKey: other.publicKey })).rejects.toThrow()
      const [p1, p2] = token.split('.')
      const body = Buffer.from(p1!, 'base64url'); body[body.length - 3] ^= 1
      await expect(verifyToken(body.toString('base64url') + '.' + p2, { publicKey: kp.publicKey })).rejects.toThrow()
      // Ed25519 token must not pass a PQ-only verifier
      const ed = await Ed25519.generateKeyPair()
      const { token: edToken } = await createToken({ ...base, algorithm: 'v1.public', privateKey: ed.privateKey })
      await expect(verifyToken(edToken, { publicKey: ed.publicKey, algorithms: ['v3.public'] })).rejects.toThrow()
    })
  })
})
