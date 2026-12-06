/** Error classes shared by the Node and web entries (no Node types here) */

import type { Algorithm } from './types/claims.js'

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
