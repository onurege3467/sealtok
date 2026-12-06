/** Wire-level types shared by the Node and web entries (no Node types here) */

export type Algorithm = 'v1.local' | 'v1.public' | 'v2.local' | 'v3.public'
export const ALGORITHMS: readonly Algorithm[] = ['v1.local', 'v1.public', 'v2.local', 'v3.public']
export type TokenFormat = 'binary' | 'protobuf'
export type TimeValue = number | string

/** Audience of createSessions() refresh tokens; verify() refuses it unless `audience` names it */
export const REFRESH_AUDIENCE = 'sealtok:refresh'
export const isRefresh = (aud: string | string[] | undefined): boolean =>
  aud === REFRESH_AUDIENCE || (Array.isArray(aud) && aud.includes(REFRESH_AUDIENCE))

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
