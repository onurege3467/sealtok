import type { KeyObject } from 'node:crypto'
/**
 * Core types and interfaces for sealtok
 * Provides type-safe token operations with full TypeScript support
 */

export type Algorithm = 'v1.local' | 'v1.public' | 'v2.local' | 'v3.public'
export const ALGORITHMS: readonly Algorithm[] = ['v1.local', 'v1.public', 'v2.local', 'v3.public']
export type TokenFormat = 'binary' | 'protobuf'
export type TimeValue = number | string

export interface TokenHeader {
  version: 'v1' | 'v2' | 'v3'
  purpose: 'local' | 'public'
  format: TokenFormat
}

export interface TokenPayload<T = Record<string, unknown>> {
  iss?: string
  sub?: string
  aud?: string | string[]
  exp?: number
  nbf?: number
  iat?: number
  jti?: string
  data?: T
}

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

export class SealtokError extends Error {
  constructor(message: string, public code: string) {
    super(message)
    this.name = 'SealtokError'
  }
}

export class TokenExpiredError extends SealtokError {
  constructor(public expiredAt: Date) {
    super('Token has expired', 'TOKEN_EXPIRED')
    this.name = 'TokenExpiredError'
  }
}

export class TokenNotBeforeError extends SealtokError {
  constructor(public notBefore: Date) {
    super('Token not active yet', 'TOKEN_NOT_BEFORE')
    this.name = 'TokenNotBeforeError'
  }
}

export class InvalidTokenError extends SealtokError {
  constructor(message: string, code = 'INVALID_TOKEN') {
    super(message, code)
    this.name = 'InvalidTokenError'
  }
}

/** The token is not a well-formed sealtok token (bad base64, header, length or payload bytes) */
export class MalformedTokenError extends InvalidTokenError {
  constructor(message: string) {
    super(message, 'MALFORMED_TOKEN')
    this.name = 'MalformedTokenError'
  }
}

/** The token is genuine, but a claim does not match: wrong issuer or audience, or no expiration */
export class ClaimError extends InvalidTokenError {
  constructor(public claim: 'iss' | 'aud' | 'exp', message: string) {
    super(message, 'INVALID_CLAIM')
    this.name = 'ClaimError'
  }
}

export class InvalidSignatureError extends SealtokError {
  constructor() {
    super('Invalid token signature', 'INVALID_SIGNATURE')
    this.name = 'InvalidSignatureError'
  }
}

export class AlgorithmMismatchError extends SealtokError {
  constructor(expected: Algorithm, received: Algorithm) {
    super(`Algorithm mismatch: expected ${expected}, received ${received}`, 'ALGORITHM_MISMATCH')
    this.name = 'AlgorithmMismatchError'
  }
}

export class TokenReusedError extends SealtokError {
  /** A refresh token was used twice: the session is revoked, so both the thief and the user are logged out. */
  constructor(public sessionId: string) {
    super('Refresh token already used; session revoked', 'TOKEN_REUSED')
    this.name = 'TokenReusedError'
  }
}

export class TokenRevokedError extends SealtokError {
  constructor(
    public jti: string,
    public revokedAt: Date,
    public reason?: string,
    public revokedIdentifierType?: 'jti' | 'user' | 'session' | 'composite',
    public revokedIdentifierValue?: string
  ) {
    super(`Token has been revoked${reason ? `: ${reason}` : ''}`, 'TOKEN_REVOKED')
    this.name = 'TokenRevokedError'
  }
}

// Export identifier types
export type {
  IdentifierConfig,
  CompositeKeyConfig,
  ExtractedIdentifiers,
  IdentifierExtractionResult,
} from './identifiers.js'
