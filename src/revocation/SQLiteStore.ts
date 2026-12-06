/**
 * SQLite-based revocation store implementation
 * Best for single-server applications with persistent storage
 */

import { RevocationStore, RevocationIdentifier, SQLiteStoreConfig } from './types.js'

interface DatabaseInstance {
  prepare(sql: string): Statement
  exec(sql: string): void
  close(): void
}

interface Statement {
  run(...params: any[]): { changes: number; lastInsertRowid: number }
  get(...params: any[]): any
  all(...params: any[]): any[]
}

export class SQLiteStore extends RevocationStore {
  protected declare config: SQLiteStoreConfig
  private db: DatabaseInstance | null = null
  private stmts = new Map<string, Statement>()

  /** Prepared statements are compiled once per SQL string and reused */
  private q(sql: string): Statement {
    let st = this.stmts.get(sql)
    if (!st) { st = this.db!.prepare(sql); this.stmts.set(sql, st) }
    return st
  }
  private initialized = false
  private Database: any = null

  constructor(config: SQLiteStoreConfig = {}) {
    super(config)
    this.config = {
      ...this.config, // keep the base defaults (sessionRevocationTtl…)
      database: './sealtok-revocations.db',
      memory: false,
      ...config,
    }
  }

  private async initialize(): Promise<void> {
    if (this.initialized) return

    if (this.config.connection) {
      this.db = this.config.connection
      this.createTables()
      this.initialized = true
      return
    }

    // Dynamic import better-sqlite3
    if (!this.Database) {
      try {
        const sqlite = await import('better-sqlite3')
        this.Database = sqlite.default || sqlite
      } catch {
        throw new Error(
          'better-sqlite3 is not installed. Please install it: npm install better-sqlite3'
        )
      }
    }

    if (this.config.memory) {
      this.db = new this.Database(':memory:')
    } else {
      this.db = new this.Database(this.config.database!)
    }

    this.createTables()
    this.initialized = true

    if (this.config.debug) {
      console.log(`[sealtok] SQLiteStore initialized: ${this.config.memory ? ':memory:' : this.config.database}`)
    }
  }

  private createTables(): void {
    if (!this.db) return

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS revoked_tokens (
        jti TEXT PRIMARY KEY,
        user_id TEXT,
        session_id TEXT,
        composite_key TEXT,
        identifiers_json TEXT,
        exp INTEGER NOT NULL,
        revoked_at INTEGER NOT NULL,
        reason TEXT
      )
    `)

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS revoked_users (
        user_id TEXT PRIMARY KEY,
        revoked_at INTEGER NOT NULL,
        reason TEXT
      )
    `)

    this.db.exec(`
      CREATE TABLE IF NOT EXISTS revoked_sessions (
        session_id TEXT PRIMARY KEY,
        jti TEXT,
        revoked_at INTEGER NOT NULL,
        reason TEXT
      )
    `)

    this.db.exec(`
      CREATE INDEX IF NOT EXISTS idx_tokens_user_id ON revoked_tokens(user_id);
      CREATE INDEX IF NOT EXISTS idx_tokens_session_id ON revoked_tokens(session_id);
      CREATE INDEX IF NOT EXISTS idx_tokens_exp ON revoked_tokens(exp);
      CREATE INDEX IF NOT EXISTS idx_composite_key ON revoked_tokens(composite_key);
    `)
  }

  private async ensureInitialized(): Promise<void> {
    if (!this.initialized) {
      await this.initialize()
    }
    if (!this.db) {
      throw new Error('SQLiteStore not initialized')
    }
  }

  async revoke(identifier: RevocationIdentifier): Promise<void> {
    await this.ensureInitialized()

    if (!this.hasValidJti(identifier)) {
      throw new Error('Cannot revoke token without jti')
    }

    const stmt = this.q(`
      INSERT OR REPLACE INTO revoked_tokens 
      (jti, user_id, session_id, exp, revoked_at, reason, identifiers_json) 
      VALUES (?, ?, ?, ?, ?, ?, ?)
    `)

    const identifiersJson = identifier.userId || identifier.sessionId 
      ? JSON.stringify({ userId: identifier.userId, sessionId: identifier.sessionId })
      : null

    stmt.run(
      identifier.jti,
      identifier.userId || null,
      identifier.sessionId || null,
      identifier.exp,
      identifier.revokedAt,
      identifier.reason || null,
      identifiersJson
    )

    if (identifier.sessionId) {
      const sessionStmt = this.q(`
        INSERT OR REPLACE INTO revoked_sessions 
        (session_id, jti, revoked_at, reason) 
        VALUES (?, ?, ?, ?)
      `)

      sessionStmt.run(
        identifier.sessionId,
        identifier.jti,
        identifier.revokedAt,
        identifier.reason || null
      )
    }

    if (this.config.debug) {
      console.log(`[sealtok] Revoked token in SQLite: ${identifier.jti}`)
    }
  }

  async revokeByCompositeKey(
    key: string,
    components: Record<string, string>,
    exp: number,
    reason?: string
  ): Promise<void> {
    await this.ensureInitialized()

    const now = Math.floor(Date.now() / 1000)
    const identifiersJson = JSON.stringify(components)

    const stmt = this.q(`
      INSERT OR REPLACE INTO revoked_tokens 
      (jti, composite_key, identifiers_json, exp, revoked_at, reason) 
      VALUES (?, ?, ?, ?, ?, ?)
    `)

    stmt.run(
      key,
      key,
      identifiersJson,
      exp,
      now,
      reason || null
    )

    if (this.config.debug) {
      console.log(`[sealtok] Revoked by composite key in SQLite: ${key}`)
    }
  }

  async consume(jti: string, exp: number, sessionId?: string): Promise<boolean> {
    await this.ensureInitialized()
    // A single INSERT OR IGNORE is atomic, also across processes sharing the file
    const r = this.q(`
      INSERT OR IGNORE INTO revoked_tokens (jti, user_id, session_id, exp, revoked_at, reason, identifiers_json)
      VALUES (?, NULL, ?, ?, ?, 'used', NULL)
    `).run(jti, sessionId || null, exp, Math.floor(Date.now() / 1000))
    return r.changes === 1
  }

  async isRevoked(jti: string): Promise<boolean> {
    await this.ensureInitialized()

    const stmt = this.q(`
      SELECT 1 FROM revoked_tokens 
      WHERE jti = ? AND exp >= ?
    `)

    const now = this.cutoff()
    const result = stmt.get(jti, now)

    return result !== undefined
  }

  async isCompositeKeyRevoked(key: string): Promise<boolean> {
    await this.ensureInitialized()

    const stmt = this.q(`
      SELECT 1 FROM revoked_tokens 
      WHERE composite_key = ? AND exp >= ?
    `)

    const now = this.cutoff()
    const result = stmt.get(key, now)

    return result !== undefined
  }

  async getRevokedTokensForUser(userId: string): Promise<string[]> {
    await this.ensureInitialized()

    const stmt = this.q(`
      SELECT jti FROM revoked_tokens 
      WHERE user_id = ? AND exp >= ?
    `)

    const now = this.cutoff()
    const results = stmt.all(userId, now)

    return results.map((row: any) => row.jti)
  }

  async revokeAllForUser(userId: string, reason?: string): Promise<void> {
    await this.ensureInitialized()

    const now = Math.floor(Date.now() / 1000)

    const updateStmt = this.q(`
      UPDATE revoked_tokens 
      SET revoked_at = ?, reason = ?
      WHERE user_id = ? AND exp >= ?
    `)

    updateStmt.run(Math.floor(Date.now() / 1000), reason || 'User revoked', userId, this.cutoff())

    const userStmt = this.q(`
      INSERT OR REPLACE INTO revoked_users 
      (user_id, revoked_at, reason) 
      VALUES (?, ?, ?)
    `)

    userStmt.run(userId, now, reason || 'User revoked')

    if (this.config.debug) {
      console.log(`[sealtok] Revoked all tokens for user: ${userId}`)
    }
  }

  async revokeSession(sessionId: string, reason?: string): Promise<void> {
    await this.ensureInitialized()

    const now = this.cutoff()

    const findStmt = this.q(`
      SELECT jti FROM revoked_tokens 
      WHERE session_id = ? AND exp >= ?
    `)

    const result = findStmt.get(sessionId, now)

    const insertStmt = this.q(`
      INSERT OR REPLACE INTO revoked_sessions 
      (session_id, jti, revoked_at, reason) 
      VALUES (?, ?, ?, ?)
    `)

    insertStmt.run(sessionId, result?.jti || null, Math.floor(Date.now() / 1000), reason || null)

    if (this.config.debug) {
      console.log(`[sealtok] Revoked session in SQLite: ${sessionId}`)
    }
  }

  async isSessionRevoked(sessionId: string): Promise<boolean> {
    await this.ensureInitialized()

    const stmt = this.q(`
      SELECT 1 FROM revoked_sessions 
      WHERE session_id = ? AND revoked_at >= ?
    `)

    const result = stmt.get(sessionId, this.ttlCutoff())
    return result !== undefined
  }

  async isUserRevoked(userId: string, iat?: number): Promise<boolean> {
    await this.ensureInitialized()
    const row = this.q('SELECT revoked_at FROM revoked_users WHERE user_id = ?').get(userId)
    return row !== undefined && row.revoked_at >= this.ttlCutoff() && RevocationStore.covers(row.revoked_at, iat)
  }

  async unrevokeUser(userId: string): Promise<void> {
    await this.ensureInitialized()
    this.q('DELETE FROM revoked_users WHERE user_id = ?').run(userId)
  }

  async cleanup(): Promise<number> {
    await this.ensureInitialized()

    const now = this.cutoff()

    const tokensStmt = this.q(`
      DELETE FROM revoked_tokens WHERE exp < ?
    `)
    const tokensResult = tokensStmt.run(now)

    // Session markers are NOT tied to a token's expiry: they live for sessionRevocationTtl (below),
    // so a revoked session stays revoked while any of its other tokens may still be valid
    const sessionsResult = { changes: 0 }

    // User and session revocations expire after sessionRevocationTtl
    const ttl = this.ttlCutoff()
    const oldUsers = this.q('DELETE FROM revoked_users WHERE revoked_at < ?').run(ttl)
    const oldSessions = this.q('DELETE FROM revoked_sessions WHERE revoked_at < ?').run(ttl)

    const totalCleaned = tokensResult.changes + sessionsResult.changes + oldUsers.changes + oldSessions.changes

    if (this.config.debug && totalCleaned > 0) {
      console.log(`[sealtok] SQLiteStore cleaned ${totalCleaned} expired entries`)
    }

    return totalCleaned
  }

  async disconnect(): Promise<void> {
    this.stopAutoCleanup()

    if (this.db && !this.config.connection) {
      this.db.close()
      this.db = null
      this.stmts.clear()
      this.initialized = false

      if (this.config.debug) {
        console.log('[sealtok] SQLiteStore disconnected')
      }
    }
  }

  getStats(): { tokens: number; users: number; sessions: number } {
    if (!this.db) {
      return { tokens: 0, users: 0, sessions: 0 }
    }

    const tokensStmt = this.q('SELECT COUNT(*) as count FROM revoked_tokens')
    const usersStmt = this.q('SELECT COUNT(*) as count FROM revoked_users')
    const sessionsStmt = this.q('SELECT COUNT(*) as count FROM revoked_sessions')

    return {
      tokens: tokensStmt.get().count,
      users: usersStmt.get().count,
      sessions: sessionsStmt.get().count,
    }
  }

  getDatabase(): DatabaseInstance | null {
    return this.db
  }
}
