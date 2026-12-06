/**
 * Sealtok — fast, minimal, post-quantum ready tokens for Node.js.
 *
 * @example
 * import { sign, verify, keys } from 'sealtok'
 * const key = keys.secret(process.env.SEALTOK_SECRET!)
 * const token = await sign({ userId: 1 }, key, { expiresIn: '1h' })
 * const { userId } = await verify(token, key)
 */

export {
  sign,
  verify,
  inspect,
  keys,
  configure,
  remoteKeys,
  SchemaError,
  type StandardSchemaV1,
  type InferOutput,
  type KeyProvider,
  type KeySetOptions,
  type KeyKind,
  type SecretKey,
  type PrivateKey,
  type PublicKey,
  type SigningKey,
  type VerifyingKey,
  type VerifyingKeys,
  type AnyKey,
  type SignOptions,
  type SealtokVerifyOptions as VerifyOptions,
} from './sealtok.js'

export {
  SealtokError,
  TokenExpiredError,
  TokenNotBeforeError,
  InvalidTokenError, MalformedTokenError, ClaimError,
  InvalidSignatureError,
  AlgorithmMismatchError,
  TokenRevokedError,
  TokenReusedError,
  type DecodedToken,
  type TimeValue,
  type Algorithm,
  type TokenFormat,
  type VerifyOptions as CoreVerifyOptions,
  type TokenPayload,
  type TokenHeader,
  type IdentifierConfig,
  type CompositeKeyConfig, type ExtractedIdentifiers,
} from './types/index.js'

// Revocation
export {
  MemoryStore,
  RedisStore,
  SQLiteStore,
  RevocationManager,
  createRevocationManager,
  type RevocationStore,
  type RevocationIdentifier,
  type RevocationStoreConfig,
  type RedisStoreConfig,
  type SQLiteStoreConfig,
} from './revocation/index.js'

// Access + refresh sessions
export { createSessions, type Sessions, type SessionOptions, type TokenPair } from './sessions.js'


export const VERSION = 'undefined'
