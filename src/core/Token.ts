/**
 * Core Token class - main API for creating and verifying tokens
 */

import { hkdfSync, randomUUID, type KeyObject } from 'node:crypto'
import type { 
  Algorithm,
  TokenConfig, 
  VerifyOptions, 
  DecodedToken, 
  TokenResult,
  TokenHeader,
  TokenPayload
} from '../types/index.js'
import { 
  SealtokError,
  TokenExpiredError,
  TokenNotBeforeError,
  InvalidTokenError, MalformedTokenError, ClaimError,
  InvalidSignatureError,
  AlgorithmMismatchError,
  TokenRevokedError
} from '../types/index.js'
import type { IdentifierConfig } from '../types/identifiers.js'
import { ALGORITHMS } from '../types/index.js'
import { Config } from '../config/index.js'
import { Encoder, BinaryFormat } from '../formats/index.js'
import { RevocationManager } from '../revocation/RevocationManager.js'
import { CryptoEngine, AES256GCM } from '../algorithms/index.js'
import { REFRESH_AUDIENCE, isRefresh } from './../types/claims.js'
import { base64UrlEncode, base64UrlDecode, getCurrentTimestamp } from '../utils/index.js'
import { IdentifierExtractor } from '../revocation/IdentifierExtractor.js'

export const DEFAULT_MAX_TOKEN_LENGTH = 256 * 1024
const HEADER_LEN = 3
const HKDF_INFO = Buffer.from('webtoken/v2/local-key')

/** Resolve a symmetric key: 32-byte Buffer as-is, strings (>= 32 chars) via HKDF-SHA256 */
function resolveSecret(secret: string | Buffer | KeyObject | undefined): Buffer | KeyObject {
  if (secret === undefined) throw new InvalidTokenError('Secret key required for local tokens')
  if (typeof secret === 'object' && !Buffer.isBuffer(secret)) return secret // prepared KeyObject, size checked by AES
  if (Buffer.isBuffer(secret)) {
    if (secret.length !== 32) throw new InvalidTokenError('Secret buffer must be exactly 32 bytes')
    return secret
  }
  if (secret.length < 32) throw new InvalidTokenError('Secret string must be at least 32 characters')
  return Buffer.from(hkdfSync('sha256', secret, Buffer.alloc(0), HKDF_INFO, 32))
}

function resolveKey(key: string | Buffer | KeyObject | undefined, kind: string): Buffer | KeyObject {
  if (key === undefined) throw new InvalidTokenError(`${kind} required for public tokens`)
  return typeof key === 'string' ? Buffer.from(key, 'base64') : key
}

/** Decoded token; `raw` is built only when read (most callers never touch it) */
function decoded_<T>(header: TokenHeader, payload: TokenPayload, signature: Buffer): DecodedToken<T> {
  let raw: DecodedToken<T>['raw'] | undefined
  return {
    header,
    payload: payload as TokenPayload<T>,
    signature,
    get raw() {
      return (raw ??= { header: Buffer.from(JSON.stringify(header)), payload: Buffer.from(JSON.stringify(payload)), signature })
    },
  }
}

export class Token {
  /**
   * Create a new token.
   * local:  base64url(header) . base64url(AES-GCM(encoded, aad = header))
   * public: base64url(header || encoded) . base64url(Ed25519(header || encoded))
   */
  static async create<TPayload = Record<string, unknown>>(
    config: TokenConfig<TPayload>
  ): Promise<TokenResult> {
    const validatedConfig = Config.validate(config)
    const payload = Config.buildPayload(validatedConfig)
    const alg = validatedConfig.algorithm
    const header: TokenHeader = {
      version: CryptoEngine.getVersion(alg),
      purpose: CryptoEngine.getPurpose(alg),
      format: validatedConfig.format,
    }
    const headerBytes = BinaryFormat.encodeHeader(header)
    const encoded = Encoder.encode(header, payload as TokenPayload, validatedConfig.format)
    if (encoded.length > validatedConfig.performance.maxPayloadSize) {
      throw new SealtokError('Payload exceeds maxPayloadSize', 'PAYLOAD_TOO_LARGE')
    }

    let token: string
    if (CryptoEngine.isLocal(alg)) {
      const encrypted = AES256GCM.encryptSync(encoded, resolveSecret(validatedConfig.secret), headerBytes)
      token = `${base64UrlEncode(headerBytes)}.${base64UrlEncode(encrypted)}`
    } else {
      const body = Buffer.concat([headerBytes, encoded])
      const signature = await new CryptoEngine(alg).sign(body, resolveKey(validatedConfig.privateKey, 'Private key'))
      token = `${base64UrlEncode(body)}.${base64UrlEncode(signature)}`
    }

    const limit = validatedConfig.maxTokenLength ?? DEFAULT_MAX_TOKEN_LENGTH
    if (token.length > limit) {
      throw new SealtokError(`Token is ${token.length} chars, over maxTokenLength (${limit}); verify() would reject it`, 'PAYLOAD_TOO_LARGE')
    }

    const exp = payload.exp!, iat = payload.iat ?? Math.floor(Date.now() / 1000)
    return { token, get expiresAt() { return new Date(exp * 1000) }, get issuedAt() { return new Date(iat * 1000) } }
  }

  /**
   * Verify and decode a token
   */
  static async verify<TPayload = Record<string, unknown>>(
    token: string,
    options: VerifyOptions
  ): Promise<DecodedToken<TPayload>> {
    try {
      if (typeof token !== 'string' || token.length > (options.maxTokenLength ?? DEFAULT_MAX_TOKEN_LENGTH)) {
        throw new MalformedTokenError('Invalid token format')
      }
      const parts = token.split('.')
      if (parts.length !== 2) {
        throw new MalformedTokenError('Invalid token format')
      }

      const part1 = base64UrlDecode(parts[0]!)
      const part2 = base64UrlDecode(parts[1]!)
      if (part1.length < HEADER_LEN) throw new MalformedTokenError('Invalid token header')
      const headerBytes = part1.subarray(0, HEADER_LEN)
      const tokenHeader = BinaryFormat.decodeHeader(headerBytes)
      const tokenAlgorithm = `${tokenHeader.version}.${tokenHeader.purpose}` as Algorithm

      // Algorithm comes from the token header, but must be allowed by the verifier
      const allowed = options.algorithms?.length
        ? options.algorithms
        : ALGORITHMS
      if (!allowed.includes(tokenAlgorithm)) {
        throw new AlgorithmMismatchError(allowed[0]!, tokenAlgorithm)
      }

      let body: Buffer
      if (CryptoEngine.isLocal(tokenAlgorithm)) {
        if (part1.length !== HEADER_LEN) throw new MalformedTokenError('Invalid token header')
        const secret = resolveSecret(options.secret)
        if (part2.length < 28) throw new MalformedTokenError('Ciphertext too short') // iv 12 + tag 16
        try {
          body = AES256GCM.decryptSync(part2, secret, headerBytes)
        } catch {
          throw new InvalidSignatureError() // a wrong key and a forged token look the same: the GCM tag fails
        }
      } else {
        const valid = await new CryptoEngine(tokenAlgorithm).verify(part1, part2, resolveKey(options.publicKey, 'Public key'))
        if (!valid) throw new InvalidSignatureError()
        body = part1.subarray(HEADER_LEN)
      }

      const decoded = Encoder.decode(body, tokenHeader.format)
      const header = decoded.header
      const payload = decoded.payload
      if (header.version !== tokenHeader.version || header.purpose !== tokenHeader.purpose || header.format !== tokenHeader.format) {
        throw new MalformedTokenError('Header mismatch')
      }
      
      // Validate issuer if specified
      if (options.issuer) {
        const issuers = Array.isArray(options.issuer) ? options.issuer : [options.issuer]
        if (!payload.iss || !issuers.includes(payload.iss)) {
          throw new ClaimError('iss', 'Invalid issuer')
        }
      }
      
      // A sessions refresh token is accepted only by a verifier that asks for its audience
      if (isRefresh(payload.aud) && !(options.audience && ([] as string[]).concat(options.audience).includes(REFRESH_AUDIENCE))) {
        throw new ClaimError('aud', 'Refresh token used where an access token is expected')
      }

      // Validate audience if specified
      if (options.audience) {
        const audiences = Array.isArray(options.audience) ? options.audience : [options.audience]
        const tokenAudiences = Array.isArray(payload.aud) ? payload.aud : [payload.aud]
        const hasMatch = tokenAudiences.some(aud => aud && audiences.includes(aud))
        if (!hasMatch) {
          throw new ClaimError('aud', 'Invalid audience')
        }
      }
      
      // Validate expiration
      if (payload.exp === undefined && options.requireExpiration !== false) {
        throw new ClaimError('exp', 'Token has no expiration')
      }
      if (payload.exp !== undefined) {
        const now = getCurrentTimestamp()
        const tolerance = options.clockTolerance || 0
        if (now > payload.exp + tolerance) {
          throw new TokenExpiredError(new Date(payload.exp * 1000))
        }
      }
      
      // Validate not before
      if (payload.nbf !== undefined) {
        const now = getCurrentTimestamp()
        const tolerance = options.clockTolerance || 0
        if (now < payload.nbf - tolerance) {
          throw new TokenNotBeforeError(new Date(payload.nbf * 1000))
        }
      }
      
      // Validate max age if specified
      if (options.maxAge !== undefined && payload.iat) {
        const maxAgeSeconds = Config.parseTime(options.maxAge) / 1000
        const now = getCurrentTimestamp()
        if (now > payload.iat + maxAgeSeconds) {
          throw new TokenExpiredError(new Date((payload.iat + maxAgeSeconds) * 1000))
        }
      }

      const decodedToken = decoded_<TPayload>(header, payload, part2)

      // Check revocation if store provided
      if (options.revocationStore && !options.skipRevocationCheck) {

        const manager = new RevocationManager({ store: options.revocationStore })
        
        // Get store config from revocation store if available
        const storeConfig = (options.revocationStore as any).identifierConfig as IdentifierConfig | undefined
        
        // Merge store config with per-token config if both exist
        const mergedConfig = Token.mergeIdentifierConfigs(storeConfig, options.identifierConfig)
        
        // Extract identifiers using IdentifierExtractor
        const identifiers = IdentifierExtractor.extractIdentifiers(payload, mergedConfig)
        
        // eslint-disable-next-line @typescript-eslint/no-explicit-any
        const isRevoked = await manager.checkRevoked(decodedToken as DecodedToken<any>, mergedConfig)

        if (isRevoked) {
          if (options.onRevoked) {
            // eslint-disable-next-line @typescript-eslint/no-explicit-any
            options.onRevoked(decodedToken as DecodedToken<any>)
          }
          
          // Find which identifier was revoked for better error message
          const identifierType = identifiers.compositeKey ? 'composite' : 
                                 identifiers.jti ? 'jti' : 
                                 identifiers.userId ? 'user' : 
                                 identifiers.sessionId ? 'session' : 'unknown'
          const identifierValue = identifiers.compositeKey || 
                                  identifiers.jti || 
                                  identifiers.userId || 
                                  identifiers.sessionId || 
                                  'unknown'
          
          throw new TokenRevokedError(
            payload.jti || 'unknown',
            new Date(),
            `Token has been revoked (${identifierType}: ${identifierValue})`
          )
        }
      }

      return decodedToken
    } catch (error) {
      if (error instanceof SealtokError) {
        throw error
      }
      throw new MalformedTokenError(`Token verification failed: ${(error as Error).message}`)
    }
  }

  /**
   * Merge global/store config with per-token config
   * Per-token config takes precedence
   */
  private static mergeIdentifierConfigs(
    storeConfig?: IdentifierConfig,
    tokenConfig?: IdentifierConfig
  ): IdentifierConfig | undefined {
    if (!storeConfig && !tokenConfig) {
      return undefined
    }

    if (!storeConfig) {
      return tokenConfig
    }

    if (!tokenConfig) {
      return storeConfig
    }

    return {
      userIdField: tokenConfig.userIdField ?? storeConfig.userIdField,
      userIdPath: tokenConfig.userIdPath ?? storeConfig.userIdPath,
      sessionIdPath: tokenConfig.sessionIdPath ?? storeConfig.sessionIdPath,
      compositeKey: tokenConfig.compositeKey ?? storeConfig.compositeKey,
      fallbackChain: tokenConfig.fallbackChain ?? storeConfig.fallbackChain,
      extractIdentifiers: tokenConfig.extractIdentifiers ?? storeConfig.extractIdentifiers,
    }
  }

  /**
   * Decode a token without verification (unsafe)
   * Only use this for debugging, always verify tokens in production
   */
  static decode<TPayload = Record<string, unknown>>(token: string): DecodedToken<TPayload> {
    try {
      const parts = token.split('.')
      
      if (parts.length !== 2) {
        throw new MalformedTokenError('Invalid token format')
      }

      const part1 = base64UrlDecode(parts[0]!)
      const part2 = base64UrlDecode(parts[1]!)
      const header = BinaryFormat.decodeHeader(part1.subarray(0, HEADER_LEN))
      if (header.purpose === 'local') {
        throw new InvalidTokenError('Cannot decode encrypted tokens without the decryption key')
      }
      const decoded = Encoder.decode(part1.subarray(HEADER_LEN), header.format)
      
      return decoded_<TPayload>(decoded.header, decoded.payload, part2)
    } catch (error) {
      throw new MalformedTokenError(`Token decode failed: ${(error as Error).message}`)
    }
  }

  /**
   * Generate a secure token ID
   */
  static generateTokenId(): string {
    return randomUUID()
  }
}

// Export main functions for convenience
export async function createToken<TPayload = Record<string, unknown>>(
  config: TokenConfig<TPayload>
): Promise<TokenResult> {
  return Token.create(config)
}

export async function verifyToken<TPayload = Record<string, unknown>>(
  token: string,
  options: VerifyOptions
): Promise<DecodedToken<TPayload>> {
  return Token.verify(token, options)
}

export function decodeToken<TPayload = Record<string, unknown>>(token: string): DecodedToken<TPayload> {
  return Token.decode(token)
}

// Re-export all types
export * from '../types/index.js'
