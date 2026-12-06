import type { KeyObject } from 'node:crypto'
/**
 * Core types and interfaces for sealtok
 * Provides type-safe token operations with full TypeScript support
 */

export { ALGORITHMS, type Algorithm, type TokenFormat, type TimeValue, type TokenHeader, type TokenPayload } from './claims.js'
import type { Algorithm, TokenFormat, TimeValue, TokenHeader, TokenPayload } from './claims.js'

export interface TokenConfig<TPayload = Record<string, unknown>> {
  format: TokenFormat
  algorithm: Algorithm
  expiresIn: TimeValue
  notBefore?: TimeValue
  issuedAt?: boolean | TimeValue
  issuer?: string
  audience?: string | string[]
  subject?: string
  tokenId?: string | (() => string)
  payload: TPayload
  /** v1.local / v2.local: 32-byte Buffer or a string of >= 32 chars (HKDF-SHA256 derived) */
  secret?: string | Buffer | KeyObject
  /** v1.public: raw 32-byte Ed25519 key; v3.public: 32-byte ML-DSA-65 seed (Buffer or base64 string) */
  privateKey?: string | Buffer | KeyObject
  /** Refuse to create a token longer than this many characters (default: 262144, same as verify) */
  maxTokenLength?: number
  performance?: {
    maxPayloadSize?: number
  }
  security?: {
    requireExpiration?: boolean
    maxClockSkew?: number
    allowedAlgorithms?: Algorithm[]
  }
}

export interface VerifyOptions {
  secret?: string | Buffer | KeyObject
  publicKey?: string | Buffer | KeyObject
  algorithms?: Algorithm[]
  issuer?: string | string[]
  audience?: string | string[]
  clockTolerance?: number
  maxAge?: TimeValue
  /** Reject tokens without `exp` (default: true) */
  requireExpiration?: boolean
  /** Reject tokens longer than this many characters before decoding (default: 262144) */
  maxTokenLength?: number
  
  // Revocation options
  revocationStore?: import('../revocation/types.js').RevocationStore
  skipRevocationCheck?: boolean
  onRevoked?: (token: DecodedToken) => void
  identifierConfig?: import('../types/identifiers.js').IdentifierConfig
}

export interface DecodedToken<TPayload = Record<string, unknown>> {
  header: TokenHeader
  payload: TokenPayload<TPayload>
  signature: Buffer
  raw: {
    header: Buffer
    payload: Buffer
    signature: Buffer
  }
}

export interface TokenResult {
  token: string
  expiresAt: Date
  issuedAt: Date
}

export type EncodedToken = string

export interface CryptoKeyPair {
  publicKey: Buffer
  privateKey: Buffer
}

export interface ICryptoEngine {
  encrypt(data: Buffer, key: Buffer | KeyObject, aad?: Buffer): Promise<Buffer>
  decrypt(data: Buffer, key: Buffer | KeyObject, aad?: Buffer): Promise<Buffer>
  sign(data: Buffer, privateKey: Buffer | KeyObject): Promise<Buffer>
  verify(data: Buffer, signature: Buffer, publicKey: Buffer | KeyObject): Promise<boolean>
  generateKey(): Promise<Buffer>
  generateKeyPair?(): Promise<CryptoKeyPair>
}

export interface IEncoder {
  encode(header: TokenHeader, payload: TokenPayload, format: TokenFormat): Buffer
  decode(data: Buffer, format: TokenFormat): { header: TokenHeader; payload: TokenPayload }
  getEncodedSize(payload: TokenPayload): number
}

export * from '../errors.js'

// Export identifier types
export type {
  IdentifierConfig,
  CompositeKeyConfig,
  ExtractedIdentifiers,
  IdentifierExtractionResult,
} from './identifiers.js'
