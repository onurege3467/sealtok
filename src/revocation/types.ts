/**
 * Token revocation types and interfaces
 */

import type { DecodedToken } from '../types/index.js'
import type { IdentifierConfig } from '../types/identifiers.js'

/**
 * Revocation identifier with all possible fields
 */
export interface RevocationIdentifier {
  /** Token ID (jti claim) */
  jti: string
  /** User ID (from payload.data or sub claim) */
  userId?: string
  /** Session ID (from payload.data.sessionId) */
  sessionId?: string
  /** Token expiration timestamp (for TTL) */
  exp: number
  /** Revocation timestamp */
  revokedAt: number
  /** Optional reason for revocation */
  reason?: string
}

/**
 * Configuration for revocation stores
 */
export interface RevocationStoreConfig {
  /** Auto cleanup interval in milliseconds */
  autoCleanupInterval?: number
  /** Prefix for keys (Redis) */
  keyPrefix?: string
  /** Enable debug logging */
  debug?: boolean
  /** Identifier configuration for extracting tokens */
  identifierConfig?: IdentifierConfig
  /** Seconds a revocation outlives the token's exp; keep ≥ the largest verify clockTolerance (default 300) */
  expiryGraceSeconds?: number
  /** Seconds a session or user-wide revocation is kept in Redis; keep ≥ your longest token lifetime (default 30 days) */
  sessionRevocationTtl?: number
}

/**
 * Redis store specific configuration
 */
export interface RedisStoreConfig extends RevocationStoreConfig {
  /** Redis host */
  host?: string
  /** Redis port */
  port?: number
  /** Redis password */
  password?: string
  /** Redis database number */
  db?: number
  /** Redis connection URL (overrides host/port) */
  url?: string
  /** Existing Redis client instance */
  client?: any
}

/**
 * SQLite store specific configuration
 */
export interface SQLiteStoreConfig extends RevocationStoreConfig {
  /** Database file path */
  database?: string
  /** Use in-memory database */
  memory?: boolean
  /** Existing database connection */
  connection?: any
}

/**
 * Abstract base class for revocation stores
 */
export abstract class RevocationStore {
  protected config: RevocationStoreConfig
  protected cleanupTimer?: NodeJS.Timeout
  /** Identifier configuration for extracting tokens */
  protected identifierConfig?: IdentifierConfig

  constructor(config: RevocationStoreConfig = {}) {
    this.config = {
      autoCleanupInterval: 60000, // 60 seconds default
      keyPrefix: 'sealtok:revoke:',
      debug: false,
      expiryGraceSeconds: 300,
      sessionRevocationTtl: 30 * 86400,
      ...config,
    }
    this.identifierConfig = config.identifierConfig
  }

  /** Revocations with exp below this unix time are expired (exp + grace, so they cover verify's clockTolerance) */
  /** User and session revocations older than this (now − sessionRevocationTtl) have expired */
  protected ttlCutoff(): number {
    return Math.floor(Date.now() / 1000) - (this.config.sessionRevocationTtl ?? 2592000)
  }

  protected cutoff(): number {
    return Math.floor(Date.now() / 1000) - (this.config.expiryGraceSeconds ?? 300)
  }

  /**
   * Revoke a token by its identifier
   */
  abstract revoke(identifier: RevocationIdentifier): Promise<void>

  /**
   * Check if a token is revoked by jti
   */
  abstract isRevoked(jti: string): Promise<boolean>

  /**
   * Get all revoked tokens for a user
   */
  abstract getRevokedTokensForUser(userId: string): Promise<string[]> // Returns JTIs

  /**
   * Revoke every token issued to a user up to now. Tokens issued later stay valid;
   * blocking an account for good is an application decision, not a token one.
   */
  abstract revokeAllForUser(userId: string, reason?: string): Promise<void>

  /**
   * Revoke a session
   */
  abstract revokeSession(sessionId: string, reason?: string): Promise<void>

  /**
   * Check if a session is revoked
   */
  abstract isSessionRevoked(sessionId: string): Promise<boolean>

  /**
   * Check whether a user-wide revocation covers a token.
   * With `iat`, only tokens issued at or before the revocation are covered, so the user can sign in again.
   * Without `iat`, returns whether any user-wide revocation is on record.
   */
  abstract isUserRevoked(userId: string, iat?: number): Promise<boolean>

  /** Remove a user-wide revocation (tokens already revoked one by one stay revoked) */
  abstract unrevokeUser(userId: string): Promise<void>

  /** True when a user revocation made at `revokedAt` covers a token issued at `iat` */
  protected static covers(revokedAt: number | undefined, iat?: number): boolean {
    return revokedAt !== undefined && (iat === undefined || iat <= revokedAt)
  }

  /**
   * Revoke by composite key
   */
  abstract revokeByCompositeKey(key: string, components: Record<string, string>, exp: number, reason?: string): Promise<void>

  /**
   * Check if a composite key is revoked
   */
  abstract isCompositeKeyRevoked(key: string): Promise<boolean>

  /**
   * Mark a jti as used, once. Returns true the first time, false if it was already used or revoked.
   * Used for refresh-token rotation; stores override this with an atomic version.
   */
  async consume(jti: string, exp: number, sessionId?: string): Promise<boolean> {
    // Serialize calls for the same jti in this process, so two overlapping refreshes cannot both win.
    // A store shared by several processes must override this with an atomic operation of its own.
    const pending = (this.consuming ??= new Map<string, Promise<boolean>>())
    if (pending.has(jti)) {
      await pending.get(jti)! // a failed attempt consumed nothing: let its error through, not a false "reused"
      return false
    }
    const p = (async () => {
      if (await this.isRevoked(jti)) return false
      // Only the jti: passing sessionId would make most stores revoke the whole session (sessionId is unused here)
      void sessionId
      await this.revoke({ jti, exp, revokedAt: Math.floor(Date.now() / 1000), reason: 'used' })
      return true
    })()
    pending.set(jti, p)
    try {
      return await p
    } finally {
      pending.delete(jti)
    }
  }
  private consuming?: Map<string, Promise<boolean>>

  /**
   * Manual cleanup of expired entries
   */
  abstract cleanup(): Promise<number> // Returns count of cleaned entries

  /**
   * Start automatic cleanup at intervals
   */
  startAutoCleanup(intervalMs?: number): void {
    const interval = intervalMs || this.config.autoCleanupInterval
    
    if (!interval || interval <= 0) {
      return
    }

    this.stopAutoCleanup() // Clear existing timer

    this.cleanupTimer = setInterval(async () => {
      try {
        const cleaned = await this.cleanup()
        if (this.config.debug && cleaned > 0) {
          console.log(`[sealtok] Cleanup removed ${cleaned} expired entries`)
        }
      } catch (error) {
        if (this.config.debug) {
          console.error('[sealtok] Cleanup error:', error)
        }
      }
    }, interval)

    if (this.config.debug) {
      console.log(`[sealtok] Auto-cleanup started with ${interval}ms interval`)
    }
  }

  /**
   * Stop automatic cleanup
   */
  stopAutoCleanup(): void {
    if (this.cleanupTimer) {
      clearInterval(this.cleanupTimer)
      this.cleanupTimer = undefined
      
      if (this.config.debug) {
        console.log('[sealtok] Auto-cleanup stopped')
      }
    }
  }

  /**
   * Disconnect from store (cleanup resources)
   */
  abstract disconnect(): Promise<void>

  /**
   * Extract revocation identifier from decoded token
   */
  static extractIdentifier(token: DecodedToken, reason?: string): RevocationIdentifier {
    const payload = token.payload
    const now = Math.floor(Date.now() / 1000)

    return {
      jti: payload.jti || '',
      userId: payload.sub || (payload.data && typeof payload.data === 'object' ? (payload.data as any).userId : undefined),
      sessionId: payload.data && typeof payload.data === 'object' ? (payload.data as any).sessionId : undefined,
      exp: payload.exp || now + 3600, // Default 1 hour if not set
      revokedAt: now,
      reason,
    }
  }

  /**
   * Check if identifier has valid jti
   */
  protected hasValidJti(identifier: RevocationIdentifier): boolean {
    return !!identifier.jti && identifier.jti.length > 0
  }
}

/**
 * Error thrown when token is revoked
 */
export class TokenRevokedError extends Error {
  constructor(
    public jti: string,
    public revokedAt: Date,
    public reason?: string,
    public revokedIdentifierType?: 'jti' | 'user' | 'session' | 'composite',
    public revokedIdentifierValue?: string
  ) {
    super(`Token has been revoked${reason ? `: ${reason}` : ''}`)
    this.name = 'TokenRevokedError'
  }
}
